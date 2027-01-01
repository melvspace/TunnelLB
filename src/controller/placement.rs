//! Place new replicas and reconcile each eligible publication independently.
use anyhow::{Context as _, Result};
use k8s_openapi::api::core::v1::Node;
use kube::ResourceExt;

use super::{
    Context,
    assignment::{Assignments, candidate_address},
    cleanup::cleanup_publication,
    publication::{ensure_publication, publication_hash, publication_id},
    reservation::ReservationConflict,
};
use crate::{
    api::{BackendPort, Publication, Server, ServiceRequest},
    jobs,
    store::PublicationRecord,
};

#[derive(Default)]
pub(super) struct Placement {
    pub ready: bool,
    pub conflict: Option<ReservationConflict>,
    pub failure: Option<jobs::Failure>,
}

impl Placement {
    pub async fn reconcile(
        assignments: &mut Assignments,
        request: &ServiceRequest,
        backend_ports: &[BackendPort],
        servers: &[Server],
        nodes: &[Node],
        context: &Context,
    ) -> Result<Self> {
        let mut placement = Self::default();
        let mut error = None;
        let mut fallback = false;

        if !assignments.reconfiguring {
            match placement
                .allocate(
                    &mut assignments.records,
                    request,
                    backend_ports,
                    servers,
                    nodes,
                    context,
                )
                .await
            {
                Ok(available) => fallback = available,
                Err(failure) => error = Some(failure),
            }
        }

        placement.ready = assignments.records.len() == usize::from(request.replicas);

        if placement.ready {
            placement.conflict = None;
        }

        for record in &mut assignments.records {
            let uid = &record.publication.server_uid;

            if assignments.paused.contains(&record.publication.id) {
                continue;
            }

            let server = servers
                .iter()
                .find(|server| server.metadata.uid.as_ref() == Some(uid))
                .context("assigned Server missing")?;
            // A conflict must either retry here or begin teardown. Starting
            // another Reserve while Remove is pending can reclaim the socket.
            let has_spare = fallback && record.provisional();
            let reserve_checks = if has_spare {
                jobs::Checks::Once
            } else {
                jobs::Checks::RetryConflicts
            };
            let result = update_record(
                record,
                server,
                request,
                backend_ports,
                reserve_checks,
                context,
            )
            .await;
            let failure = match result {
                Ok(published) => {
                    placement.ready &= published;
                    continue;
                }
                Err(failure) => failure,
            };
            placement.ready = false;

            if let Some(reason) = failure.downcast_ref::<ReservationConflict>() {
                placement.conflict = Some(*reason);

                if has_spare {
                    // One verified spare can replace at most one replica.
                    fallback = false;
                    context
                        .conflicts
                        .remember(&record.publication, server, *reason);

                    if let Err(failure) = cleanup_publication(record, context, false).await {
                        error = Some(failure);
                    }
                }

                continue;
            }

            match failure.downcast::<jobs::Failure>() {
                Ok(diagnostic) => placement.failure = Some(diagnostic),
                Err(failure) => error = Some(failure),
            }
        }

        if let Some(error) = error {
            return Err(error);
        }

        Ok(placement)
    }

    /// Return whether another eligible Server exists if the host rejects
    /// a provisional reservation. A committed removal blocks new placements
    /// until all remote and local state from the failed attempt is cleared.
    async fn allocate(
        &mut self,
        records: &mut Vec<PublicationRecord>,
        request: &ServiceRequest,
        backend_ports: &[BackendPort],
        servers: &[Server],
        nodes: &[Node],
        context: &Context,
    ) -> Result<bool> {
        let requested = usize::from(request.replicas);
        let automatic = request.servers.is_empty();
        let needs_alternate = automatic && records.iter().any(PublicationRecord::provisional);

        if records.len() >= requested && !needs_alternate {
            return Ok(false);
        }

        for server in servers {
            if records
                .iter()
                .any(|record| server.metadata.uid.as_ref() == Some(&record.publication.server_uid))
            {
                continue;
            }

            let Some(address) = candidate_address(server, servers, request, nodes, context)? else {
                continue;
            };

            let server_uid = server.uid().context("Server UID missing")?;
            let id = publication_id(&request.uid, &server_uid);

            if let Some(reason) = context.conflicts.active(&id, server, request) {
                self.conflict = Some(reason);
                continue;
            }

            if records.len() >= requested {
                if !automatic {
                    break;
                }

                if context.store.can_allocate(server, request, &id).await? {
                    return Ok(true);
                }

                continue;
            }

            let control_port = match context
                .store
                .allocate_unpublished(server, request, &id)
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
                backend_ports: backend_ports.to_vec(),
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

        Ok(false)
    }
}

async fn update_record(
    record: &mut PublicationRecord,
    server: &Server,
    request: &ServiceRequest,
    backend_ports: &[BackendPort],
    reserve_checks: jobs::Checks,
    context: &Context,
) -> Result<bool> {
    // NetworkPolicy follows targetPort changes. The client still dials the
    // same ClusterIP and does not restart for ordinary backend Pod churn.
    let previous_hash = publication_hash(&record.publication, &context.resources)?;
    record.publication.service = request.clone();
    record.backend_ports = backend_ports.to_vec();
    record.server_spec = server.spec.clone();
    record.config_hash = publication_hash(&record.publication, &context.resources)?;

    // Names and PROXY mode affect only frpc. The allocation check above
    // guarantees that frps's immutable configuration remains unchanged.
    if record.applied_hash.as_ref() == Some(&previous_hash) {
        record.applied_hash = Some(record.config_hash.clone());
    }

    context.store.save_record(record).await?;

    ensure_publication(record, server, reserve_checks, context).await
}
