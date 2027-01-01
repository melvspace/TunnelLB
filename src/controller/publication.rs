use crate::{
    api::{
        MANAGED_LABEL, PUBLICATION_LABEL, PortRange, Publication, SERVER_LABEL, SERVICE_UID_LABEL,
        Server,
    },
    connector::GuardConfig,
    jobs::{self, State},
    provision::Operation,
    resources::{self, ResourceOptions},
    store::PublicationRecord,
    transport,
};
use anyhow::{Result, ensure};
use k8s_openapi::{
    ByteString,
    api::{apps::v1::Deployment, core::v1::Secret, networking::v1::NetworkPolicy},
    apimachinery::pkg::apis::meta::v1::ObjectMeta,
};
use kube::Api;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{borrow::Cow, collections::BTreeMap};

use super::{
    Context,
    cleanup::{rotate_credentials, terminate_connector},
    kubernetes::apply_owned,
    reservation::reserve_publication,
    server::{request_for, verify_pin},
};

/// A confirmed host claim is the authority for its sockets, including when
/// rebuilding a lost ledger. Authorization and SSH identity still come from
/// the current Server.
pub(super) fn allocation_server<'a>(
    record: &PublicationRecord,
    server: &'a Server,
) -> Cow<'a, Server> {
    if record.provisional() {
        return Cow::Borrowed(server);
    }

    let publication = &record.publication;
    let control = publication.control_port;
    let last = publication.metrics_port().unwrap_or(control);
    let mut granted = server.clone();
    granted.spec.control_port_range = PortRange {
        start: control,
        end: last,
    };
    granted.spec.reserved_ports.retain(|number| {
        !(control..=last).contains(number)
            && !publication
                .service
                .ports
                .iter()
                .any(|port| port.port == *number)
    });

    Cow::Owned(granted)
}

pub(super) async fn ensure_publication(
    record: &mut PublicationRecord,
    server: &Server,
    reserve_checks: jobs::Checks,
    context: &Context,
) -> Result<bool> {
    ensure!(
        !record.removing,
        "cannot restore a publication committed to removal"
    );

    if record.rotating_credentials {
        rotate_credentials(record, context).await?;

        return Ok(false);
    }

    let publication = record.publication.clone();
    let deployments: Api<Deployment> = context.api();
    let existing = deployments.get_opt(&publication.id).await?;
    let matching = existing
        .as_ref()
        .is_some_and(|deployment| connector_matches(deployment, &record.config_hash));

    // The actual template, not the already-saved desired hash, proves which
    // connector is running after a crash. Drain orphan children even when the
    // Deployment has disappeared before changing its Secret or recreating it.
    if !matching && !terminate_connector(&publication, context).await? {
        return Ok(false);
    }

    let control = context
        .store
        .allocate(&allocation_server(record, server), &publication)
        .await?;

    if control != publication.control_port {
        // A crash can leave the confirmed host selection in the ledger before
        // it reaches the record. No Apply is allowed before reserved is saved.
        ensure!(
            record.provisional(),
            "publication lease differs from persisted control port"
        );
        record.publication.control_port = control;
        record.config_hash = publication_hash(&record.publication, &context.resources)?;
        context.store.save_record(record).await?;

        return Ok(false);
    }

    let pin = context
        .store
        .pin(&publication.server_uid)
        .await?
        .ok_or_else(|| jobs::Failure::from(crate::provision::Diagnostic::HostPinMissing))?;
    verify_pin(server, &pin)?;
    ensure!(
        pin.address == publication.server_address.to_string()
            && pin.ssh_port == server.spec.ssh.port,
        "pinned address mismatch"
    );
    let (credentials, generation) = if let Some(generation) = &record.credential_generation {
        let credentials = context.store.existing_credentials(&publication).await?;
        let Some(credentials) = credentials.filter(|credentials| {
            transport::credential_generation(&credentials.certificate_pem) == *generation
        }) else {
            // Remove fences the recorded generation even if the Secret is gone.
            // Never issue a replacement while old credentials can still be used.
            rotate_credentials(record, context).await?;

            return Ok(false);
        };

        (credentials, generation.clone())
    } else {
        let credentials = context.store.credentials(&publication).await?;
        let generation = transport::credential_generation(&credentials.certificate_pem);
        record.credential_generation = Some(generation.clone());
        context.store.save_record(record).await?;

        (credentials, generation)
    };

    if !record.reserved {
        let granted = allocation_server(record, server);
        reserve_publication(record, &granted, &pin, &generation, reserve_checks, context).await?;

        // Reservation may choose a different control port. Use the newly
        // persisted publication on the next pass before constructing Apply.
        return Ok(false);
    }

    let mut failure = None;

    // Healthy connectors also need remote reconciliation: missing public-port
    // rules do not affect FRP registration. Unchanged Apply repairs UFW without
    // restarting FRP or changing the connector template.
    let mut request = request_for(
        server,
        Operation::Apply,
        publication.server_address,
        Some(&pin),
    );
    request.publication = Some(publication.clone());
    request.generation = Some(generation);
    request.server_config = Some(transport::server_config(&publication, &credentials)?);
    request.server_certificate = Some(credentials.certificate_pem.clone());
    request.server_private_key = Some(credentials.private_key_pem.clone());
    let revision = format!("apply:{}", record.config_hash);
    let applied = record.applied_hash.as_ref() == Some(&record.config_hash);
    let checks = if applied {
        jobs::Checks::Periodic
    } else {
        jobs::Checks::Once
    };

    match jobs::reconcile(
        &context.client,
        &context.resources,
        server,
        &request,
        &revision,
        checks,
    )
    .await?
    {
        State::Pending => {
            // Existing clients retain last configuration through edge/API outages.
            if !applied {
                return Ok(false);
            }
        }

        State::Failed(error) => {
            if !applied {
                return Err(error.into());
            }

            // A failed remote repair must not block local Secret, policy,
            // or Deployment repairs for an already-applied configuration.
            failure = Some(error);
        }
        State::Complete(_) => {
            record.applied_hash = Some(record.config_hash.clone());
            context.store.save_record(record).await?;
        }
    }

    if record.applied_hash.as_ref() != Some(&record.config_hash) {
        return Ok(false);
    }

    let config = transport::client_config(&publication, &credentials)?;
    let secret_name = format!("client-{}", publication.id);
    let secret = Secret {
        metadata: publication_metadata(&secret_name, &publication, &context.config.namespace),
        type_: Some("Opaque".into()),
        data: Some(BTreeMap::from([
            ("frpc.toml".into(), ByteString(config.into_bytes())),
            (
                "ca.crt".into(),
                ByteString(credentials.certificate_pem.into_bytes()),
            ),
            (
                "guard.json".into(),
                ByteString(serde_json::to_vec(&GuardConfig::for_publication(
                    &publication,
                ))?),
            ),
        ])),
        ..Default::default()
    };
    apply_owned(&context.api::<Secret>(), &secret).await?;
    let policy =
        resources::connector_policy(&publication, &record.backend_ports, &context.resources);
    apply_owned(&context.api::<NetworkPolicy>(), &policy).await?;
    let deployment = resources::connector_deployment(
        &publication,
        &record.backend_ports,
        &secret_name,
        &context.resources,
        &record.config_hash,
    );
    apply_owned(&deployments, &deployment).await?;
    let healthy = deployments
        .get(&publication.id)
        .await
        .is_ok_and(|d| deployment_ready(&d));

    if healthy {
        record.published = true;
    }

    context.store.save_record(record).await?;

    if let Some(error) = failure {
        return Err(error.into());
    }

    Ok(healthy)
}

pub fn publication_id(service_uid: &str, server_uid: &str) -> String {
    format!(
        "p-{}",
        &hex::encode(Sha256::digest(format!("{service_uid}/{server_uid}")))[..32]
    )
}

pub(super) fn publication_hash(
    publication: &Publication,
    options: &ResourceOptions,
) -> Result<String> {
    // Endpoint changes update policy only, preserving established connections.
    let value = json!({
        "edge": publication.server_address, "control": publication.control_port,
        "ip": publication.service.cluster_ip, "ports": publication.service.ports,
        "selector": publication.service.selector, "image": options.image,
        "pullPolicy": options.pull_policy, "worker": options.service_account,
        "connectorMetricsAddress": options.metrics_address,
        "frp": transport::FRP_VERSION, "frpMetrics": publication.frp_metrics,
    });
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(&value)?)))
}

pub(super) fn deployment_ready(deployment: &Deployment) -> bool {
    deployment.metadata.deletion_timestamp.is_none()
        && deployment.status.as_ref().is_some_and(|s| {
            s.observed_generation >= deployment.metadata.generation
                && s.available_replicas.unwrap_or(0) > 0
                && s.updated_replicas.unwrap_or(0) > 0
        })
}

pub(super) fn connector_matches(deployment: &Deployment, hash: &str) -> bool {
    deployment.metadata.deletion_timestamp.is_none()
        && deployment
            .spec
            .as_ref()
            .and_then(|spec| spec.template.metadata.as_ref())
            .and_then(|metadata| metadata.annotations.as_ref())
            .and_then(|annotations| annotations.get("tunnellb.io/config-hash"))
            .map(String::as_str)
            == Some(hash)
}

pub(super) fn publication_metadata(
    name: &str,
    publication: &Publication,
    namespace: &str,
) -> ObjectMeta {
    ObjectMeta {
        name: Some(name.into()),
        namespace: Some(namespace.into()),
        labels: Some(BTreeMap::from([
            (MANAGED_LABEL.into(), "tunnellb".into()),
            (PUBLICATION_LABEL.into(), publication.id.clone()),
            (SERVER_LABEL.into(), publication.server_name.clone()),
            (SERVICE_UID_LABEL.into(), publication.service.uid.clone()),
        ])),
        ..Default::default()
    }
}
