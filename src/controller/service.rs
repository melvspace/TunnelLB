use crate::{
    api::{CLASS, Publication, SERVICE_UID_LABEL, Server},
    jobs,
    store::PublicationRecord,
    validation,
};
use anyhow::{Context as _, Result};
use k8s_openapi::api::core::v1::{Namespace, Node, Service};
use kube::{Api, ResourceExt, api::ListParams, runtime::controller::Action};
use std::sync::Arc;

use super::{
    Context, ReconcileError,
    assignment::{Assignments, candidate_address},
    backends::verified_backends,
    cleanup::{cleanup_publication, cleanup_publications, terminate_connectors},
    conditions::{patch_condition, published_ips, service_condition},
    kubernetes::{force_delete, has_finalizer, set_finalizer},
    publication::{ensure_publication, publication_hash, publication_id},
    reservation::ReservationConflict,
};

pub(super) async fn reconcile_service(
    service: Arc<Service>,
    context: Arc<Context>,
) -> Result<Action, ReconcileError> {
    if !needs_reconciliation(&service) {
        return Ok(Action::await_change());
    }

    let _lock = context.serial.lock().await;
    let started = std::time::Instant::now();
    let result = service_inner(&service, &context).await;
    let reason = result
        .as_ref()
        .err()
        .and_then(|e| e.downcast_ref::<jobs::Failure>())
        .map_or(
            if result.is_ok() {
                "none"
            } else {
                "ReconcileFailed"
            },
            jobs::Failure::reason,
        );
    crate::metrics::operation(
        "reconcile",
        "service",
        reason,
        started.elapsed().as_secs_f64(),
    );

    match result {
        Ok(()) => Ok(context.action()),
        Err(error) => {
            let failure = error.downcast_ref::<jobs::Failure>();
            let reason = failure.map_or("ReconcileFailed", jobs::Failure::reason);
            let message = failure.map_or_else(
                || "Operation failed and will retry; check Server and SSH Job state.".into(),
                ToString::to_string,
            );
            let _ = service_condition(&service, &context, false, reason, &message, None).await;
            Err(ReconcileError)
        }
    }
}

pub(super) async fn service_inner(service: &Service, context: &Context) -> Result<()> {
    let managed = is_managed(service);
    let namespace = service.namespace().context("Service namespace missing")?;
    let uid = service.uid().context("Service UID missing")?;
    let services: Api<Service> = Api::namespaced(context.client.clone(), &namespace);
    let records = context
        .store
        .records(&format!("{SERVICE_UID_LABEL}={uid}"))
        .await?;

    if !managed && !has_finalizer(service) && records.is_empty() {
        return Ok(());
    }

    if service.metadata.deletion_timestamp.is_some() || !managed {
        let cleanup = cleanup_publications(&records, context, false).await;
        let complete = matches!(cleanup, Ok(true));

        // Tenant abandonment can detach the Service, never its port lease.
        if !complete && force_delete(service) {
            let stopped = terminate_connectors(&records, context).await?;

            if stopped {
                detach_service(&services, service, context).await?;
            }

            return Ok(());
        }

        cleanup?;

        if complete {
            detach_service(&services, service, context).await?;
        } else if has_finalizer(service) {
            service_condition(
                service,
                context,
                false,
                "CleanupPending",
                "Waiting for connector termination and remote cleanup.",
                Some(vec![]),
            )
            .await?;
        }

        return Ok(());
    }

    let mut assignments = Assignments::resume(records, context).await;

    if assignments.reconfiguring && assignments.records.is_empty() {
        if let Some(error) = assignments.cleanup_error {
            return Err(error);
        }

        return reconfiguring(service, context, &[]).await;
    }

    if !has_finalizer(service) {
        set_finalizer(&services, service, true).await?;

        return Ok(());
    }

    let ns = Api::<Namespace>::all(context.client.clone())
        .get(&namespace)
        .await?;
    let request = match validation::service_request(service, &ns) {
        Ok(request) => request,
        Err(error) => {
            terminate_connectors(&assignments.records, context).await?;

            return service_condition(
                service,
                context,
                false,
                "InvalidService",
                &error.to_string(),
                Some(published_ips(&assignments.records)),
            )
            .await;
        }
    };
    let backends = match verified_backends(service, &request, context).await {
        Ok(ports) => Ok(ports),
        Err(error) if error.is::<kube::Error>() => return Err(error),
        Err(error)
            if error
                .downcast_ref::<validation::ValidationError>()
                .is_some_and(validation::ValidationError::is_backend_unavailable) =>
        {
            Err(error)
        }
        Err(error) => {
            terminate_connectors(&assignments.records, context).await?;

            return service_condition(
                service,
                context,
                false,
                "BackendNotVerified",
                &error.to_string(),
                Some(published_ips(&assignments.records)),
            )
            .await;
        }
    };
    let unavailable = backends.is_err();

    let mut servers = Api::<Server>::all(context.client.clone())
        .list(&ListParams::default())
        .await?
        .items;
    servers.sort_by_key(ResourceExt::name_any);
    let nodes = Api::<Node>::all(context.client.clone())
        .list(&ListParams::default())
        .await?
        .items;

    assignments
        .reconcile(&request, &servers, &nodes, unavailable, context)
        .await?;

    let mut records = assignments.records;

    if (unavailable || records.is_empty()) && assignments.reconfiguring {
        if let Some(error) = assignments.cleanup_error {
            return Err(error);
        }

        return reconfiguring(service, context, &records).await;
    }

    if unavailable && let Some((reason, message)) = assignments.diagnostic {
        return service_condition(
            service,
            context,
            false,
            reason,
            message,
            Some(published_ips(&records)),
        )
        .await;
    }

    let requested = usize::from(request.replicas);

    let backend_ports = match backends {
        Ok(ports) => ports,
        Err(error) => {
            return service_condition(
                service,
                context,
                false,
                "BackendUnavailable",
                &error.to_string(),
                Some(published_ips(&records)),
            )
            .await;
        }
    };

    let mut conflict = None;
    let mut candidates = Vec::new();

    let needs_placement = records.len() < requested
        || (request.servers.is_empty() && records.iter().any(PublicationRecord::provisional));

    if needs_placement && !assignments.reconfiguring {
        for server in &servers {
            if let Some(address) = candidate_address(server, &servers, &request, &nodes, context)? {
                candidates.push((server, address));
            }
        }
    }

    for &(server, address) in &candidates {
        if records.len() >= requested {
            break;
        }

        if records
            .iter()
            .any(|record| server.metadata.uid.as_ref() == Some(&record.publication.server_uid))
        {
            continue;
        }

        let server_uid = server.uid().context("Server UID missing")?;
        let id = publication_id(&uid, &server_uid);

        if let Some(reason) = context.conflicts.active(&id, server, &request) {
            conflict = Some(reason);
            continue;
        }

        let control_port = match context
            .store
            .allocate_unpublished(server, &request, &id)
            .await
        {
            Ok(port) => port,
            Err(error) if error.is::<crate::allocation::AllocationConflict>() => continue,
            Err(error) => return Err(error),
        };
        let publication = Publication {
            frp_metrics: true,
            id,
            server_name: server.name_any(),
            server_uid,
            server_address: address,
            control_port,
            service: request.clone(),
        };
        let record = PublicationRecord {
            config_hash: publication_hash(&publication, &context.resources)?,
            publication,
            server_spec: server.spec.clone(),
            backend_ports: backend_ports.clone(),
            applied_hash: None,
            published: false,
            removing: false,
            credential_generation: None,
            rotating_credentials: false,
            reserved: false,
        };
        context.store.save_record(&record).await?;
        records.push(record);
    }

    let may_retry_elsewhere = request.servers.is_empty()
        && candidates.iter().any(|(server, _)| {
            records
                .iter()
                .all(|record| server.metadata.uid.as_ref() != Some(&record.publication.server_uid))
        });
    let mut ready = records.len() == requested;
    let mut failure = None;

    if ready {
        conflict = None;
    }

    for record in &mut records {
        if assignments.paused.contains(&record.publication.id) {
            continue;
        }

        let server = servers
            .iter()
            .find(|m| m.uid().as_deref() == Some(record.publication.server_uid.as_str()))
            .context("assigned Server missing")?;
        // NetworkPolicy follows targetPort changes. The client still dials the
        // same ClusterIP and does not restart for ordinary backend Pod churn.
        let previous_hash = publication_hash(&record.publication, &context.resources)?;
        record.publication.service = request.clone();
        record.backend_ports = backend_ports.clone();
        record.server_spec = server.spec.clone();
        record.config_hash = publication_hash(&record.publication, &context.resources)?;

        // Names and PROXY mode affect only frpc. The allocation check above
        // guarantees that frps's immutable configuration remains unchanged.
        if record.applied_hash.as_ref() == Some(&previous_hash) {
            record.applied_hash = Some(record.config_hash.clone());
        }

        context.store.save_record(record).await?;
        match ensure_publication(record, server, context).await {
            Ok(published) => ready &= published,
            Err(error) => match error.downcast::<ReservationConflict>() {
                Ok(reason) => {
                    ready = false;
                    conflict = Some(reason);

                    if may_retry_elsewhere && record.provisional() {
                        context
                            .conflicts
                            .remember(&record.publication, server, reason);
                        cleanup_publication(record, context, false).await?;
                    }
                }
                Err(error) => match error.downcast::<jobs::Failure>() {
                    Ok(error) => {
                        ready = false;
                        failure = Some(error);
                    }
                    Err(error) => return Err(error),
                },
            },
        }
    }

    if let Some(error) = assignments.cleanup_error {
        return Err(error);
    }

    if assignments.reconfiguring {
        return reconfiguring(service, context, &records).await;
    }

    if let Some((reason, message)) = assignments.diagnostic {
        return service_condition(
            service,
            context,
            false,
            reason,
            message,
            Some(published_ips(&records)),
        )
        .await;
    }

    if let Some(error) = failure {
        return service_condition(
            service,
            context,
            false,
            error.reason(),
            &error.to_string(),
            Some(published_ips(&records)),
        )
        .await;
    }

    if let Some(conflict) = conflict {
        return service_condition(
            service,
            context,
            false,
            conflict.reason(),
            &conflict.to_string(),
            Some(published_ips(&records)),
        )
        .await;
    }

    let reason = if ready {
        "Published"
    } else if records.len() < requested && request.server_selector.is_some() {
        "ServerSelectorUnsatisfied"
    } else if records.len() < requested {
        "AllocationPending"
    } else {
        "Connecting"
    };
    let selector_shortfall = format!(
        "Server selector has allocated {} of {requested} requested replicas; waiting for matching, authorized, ready Servers with free ports.",
        records.len(),
    );
    let message = if ready {
        "Every requested edge has registered the publication."
    } else if records.len() < requested && request.server_selector.is_some() {
        &selector_shortfall
    } else if records.len() < requested {
        "Waiting for an eligible ready Server with free ports."
    } else {
        "Waiting for remote provisioning or tunnel registration; previously published addresses are retained."
    };
    service_condition(
        service,
        context,
        ready,
        reason,
        message,
        Some(published_ips(&records)),
    )
    .await
}

async fn detach_service(
    services: &Api<Service>,
    service: &Service,
    context: &Context,
) -> Result<()> {
    if !has_finalizer(service) {
        return Ok(());
    }

    if service.metadata.deletion_timestamp.is_none()
        && patch_condition(
            service,
            context,
            false,
            "Removed",
            "Tunnel publication removed.",
            Some(vec![]),
        )
        .await?
    {
        // Updating status changed resourceVersion. The next watch event
        // confirms this Service is still unmanaged before finalizer removal.
        return Ok(());
    }

    set_finalizer(services, service, false).await
}

async fn reconfiguring(
    service: &Service,
    context: &Context,
    records: &[PublicationRecord],
) -> Result<()> {
    service_condition(
        service,
        context,
        false,
        "Reconfiguring",
        "Finishing cleanup before creating a replacement publication.",
        Some(published_ips(records)),
    )
    .await
}

pub(super) fn needs_reconciliation(service: &Service) -> bool {
    is_managed(service) || has_finalizer(service)
}

pub(super) fn is_managed(service: &Service) -> bool {
    service.spec.as_ref().is_some_and(|s| {
        s.type_.as_deref() == Some("LoadBalancer")
            && s.load_balancer_class.as_deref() == Some(CLASS)
    })
}
