use crate::{
    api::{SERVER_LABEL, Server, ServerStatus},
    jobs::{self, State},
    provision::{Diagnostic, Operation, Request},
    store::HostPin,
    validation,
};
use anyhow::{Context as _, Result};
use k8s_openapi::api::core::v1::Node;
use kube::{
    Api, ResourceExt,
    api::{ListParams, Patch, PatchParams},
    runtime::controller::Action,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, net::Ipv4Addr, sync::Arc};

use super::{
    Context, ReconcileError,
    cleanup::{cleanup_publications, remote_operations_running, terminate_connectors},
    kubernetes::{force_delete, has_finalizer, set_finalizer},
};

pub(super) async fn reconcile_server(
    server: Arc<Server>,
    context: Arc<Context>,
) -> Result<Action, ReconcileError> {
    let _lock = context.serial.lock().await;
    let started = std::time::Instant::now();
    let result = server_inner(&server, &context).await;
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
        "server",
        reason,
        started.elapsed().as_secs_f64(),
    );

    match result {
        Ok(()) => Ok(context.action()),
        Err(_) if cleanup_complete(&server) => Err(ReconcileError),
        Err(error) => {
            let failure = error.downcast_ref::<jobs::Failure>();
            let reason = failure.map_or("ReconcileFailed", jobs::Failure::reason);
            let message = failure.map_or_else(
                || "Operation failed; inspect SSH Job state and configuration. Credentials are never included in errors.".into(),
                ToString::to_string,
            );
            let phase = if server.metadata.deletion_timestamp.is_some() {
                "Deleting"
            } else {
                "Degraded"
            };
            let _ = server_status(&server, &context, phase, reason, &message).await;
            Err(ReconcileError)
        }
    }
}

pub(super) async fn server_inner(server: &Server, context: &Context) -> Result<()> {
    let servers: Api<Server> = Api::all(context.client.clone());

    if server.metadata.deletion_timestamp.is_some() {
        return delete_server(server, context).await;
    }

    let nodes = Api::<Node>::all(context.client.clone())
        .list(&ListParams::default())
        .await?;
    let address = match validation::validate_server(
        server,
        &nodes.items,
        context.config.allow_private_servers,
    ) {
        Ok(address) => address,
        Err(error) => {
            let reason = match error.downcast_ref::<validation::ValidationError>() {
                Some(validation::ValidationError::NoControlPair) => "ControlPortsExhausted",
                _ => "InvalidServer",
            };

            return server_status(server, context, "Invalid", reason, &error.to_string()).await;
        }
    };
    // Duplicate addresses would give two independent ledgers authority over the
    // same host. Refuse both; an existing host owner also enforces UID ownership.
    let all = servers.list(&ListParams::default()).await?;

    if all
        .items
        .iter()
        .any(|other| other.uid() != server.uid() && other.spec.address == server.spec.address)
    {
        let mut records = context
            .store
            .records(&format!("{SERVER_LABEL}={}", server.name_any()))
            .await?;
        records.retain(|record| {
            server.uid().as_deref() == Some(&record.publication.server_uid)
                && record.publication.server_address == address
        });
        terminate_connectors(&records, context).await?;

        return server_status(
            server,
            context,
            "Invalid",
            "AddressConflict",
            "Each edge address must belong to exactly one Server.",
        )
        .await;
    }

    if !has_finalizer(server) {
        set_finalizer(&servers, server, true).await?;

        return Ok(());
    }

    let uid = server.uid().context("Server has no UID")?;
    let pin = context.store.pin(&uid).await?;

    if pin.is_none() && expects_pin(server) {
        return server_status(
            server,
            context,
            "Degraded",
            "HostPinMissing",
            &Diagnostic::HostPinMissing.to_string(),
        )
        .await;
    }

    if let Some(pin) = &pin
        && (pin.address != server.spec.address || pin.ssh_port != server.spec.ssh.port)
    {
        return server_status(
            server,
            context,
            "Invalid",
            "PinnedAddressChanged",
            "Delete and clean up the Server before changing its SSH address or port.",
        )
        .await;
    }

    if let Some(pin) = &pin {
        verify_pin(server, pin)?;

        if enrollment_current(server, context)? {
            return pinned_status(server, context, pin, true).await;
        }
    }

    let request = request_for(server, Operation::Enroll, address, pin.as_ref());
    let enrolled_revision = enrollment_revision(server, &context.resources.image)?;
    // A verified enrollment starts a new cycle. Reverting a failed SSH
    // edit must not reuse a completed Job from before the edit.
    let previous = server
        .status
        .as_ref()
        .and_then(|status| status.last_enrollment_time.as_deref())
        .unwrap_or_default();
    let revision = format!("enroll:{enrolled_revision}:{previous}");
    let state = jobs::run(
        &context.client,
        &context.resources,
        server,
        &request,
        &revision,
    )
    .await?;

    match state {
        State::Pending => {
            server_status(
                server,
                context,
                "Pending",
                "Enrolling",
                "Checking the SSH host key and installing the pinned edge runtime.",
            )
            .await?;
        }
        State::Failed(error) => {
            server_status(
                server,
                context,
                "Degraded",
                error.reason(),
                &error.to_string(),
            )
            .await?;
        }
        State::Complete(outcome) => {
            let pin = HostPin {
                known_hosts: outcome.known_hosts,
                fingerprint: outcome.fingerprint,
                address: address.to_string(),
                ssh_port: server.spec.ssh.port,
            };
            context.store.save_pin(&uid, &pin).await?;

            pinned_status(server, context, &pin, !outcome.architecture.is_empty()).await?;
        }
    }

    Ok(())
}

pub(super) async fn delete_server(server: &Server, context: &Context) -> Result<()> {
    if !has_finalizer(server) {
        return Ok(());
    }

    let uid = server.uid().context("Server UID missing")?;

    // A finalizer patch can fail after deleting the pin. This checkpoint
    // makes that retry local only, without relaxing the missing-pin rule.
    if cleanup_complete(server) {
        context.store.delete_pin(&uid).await?;

        return set_finalizer(&Api::<Server>::all(context.client.clone()), server, false).await;
    }

    let abandon = force_delete(server);
    let selector = format!("{SERVER_LABEL}={}", server.name_any());
    let mut records = context.store.records(&selector).await?;
    records.retain(|record| record.publication.server_uid == uid);
    let complete = cleanup_publications(&records, context, abandon).await?;

    if !complete || remote_operations_running(context, &selector, &server.name_any(), &uid).await? {
        return server_status(
            server,
            context,
            "Deleting",
            "CleanupPending",
            "Waiting for connector termination and remote cleanup.",
        )
        .await;
    }

    let pin = if abandon {
        None
    } else {
        context.store.pin(&uid).await?
    };

    if !abandon && pin.is_none() && expects_pin(server) {
        return server_status(
            server,
            context,
            "Deleting",
            "HostPinMissing",
            &Diagnostic::HostPinMissing.to_string(),
        )
        .await;
    }

    if let Some(pin) = pin {
        verify_pin(server, &pin)?;
        let target = pinned_server(server.clone(), &pin);
        let request = request_for(
            &target,
            Operation::Uninstall,
            pin.address.parse()?,
            Some(&pin),
        );
        match jobs::run(
            &context.client,
            &context.resources,
            &target,
            &request,
            "uninstall",
        )
        .await?
        {
            State::Pending => {
                return server_status(
                    server,
                    context,
                    "Deleting",
                    "CleanupPending",
                    "Remote uninstall is pending. Force-delete explicitly abandons remote resources.",
                )
                .await;
            }

            State::Failed(error) => return Err(error.into()),
            State::Complete(_) => {}
        }
    }

    jobs::cleanup(&context.client, &context.config.namespace, &selector, &uid).await?;
    context.store.gc_allocations(&uid, &BTreeSet::new()).await?;
    context.store.delete_ledger(&uid).await?;

    server_status(
        server,
        context,
        "Deleting",
        "CleanupComplete",
        "Remote cleanup finished or was explicitly abandoned. Removing local state.",
    )
    .await
}

fn cleanup_complete(server: &Server) -> bool {
    server.metadata.deletion_timestamp.is_some()
        && server
            .status
            .as_ref()
            .is_some_and(|status| status.phase == "Deleting" && status.reason == "CleanupComplete")
}

fn expects_pin(server: &Server) -> bool {
    server.status.as_ref().is_some_and(|status| {
        status.host_pin_digest.is_some()
            || status.enrolled_revision.is_some()
            || status.phase == "Ready"
            || matches!(status.reason.as_str(), "HostKeyPinned" | "HostPinMissing")
    })
}

pub(super) fn verify_pin(server: &Server, pin: &HostPin) -> Result<()> {
    if let Some(expected) = server
        .status
        .as_ref()
        .and_then(|s| s.host_pin_digest.as_ref())
        && *expected != pin.digest()
    {
        return Err(jobs::Failure::from(Diagnostic::SshHostKeyMismatch).into());
    }

    Ok(())
}

pub(super) fn pinned_server(mut server: Server, pin: &HostPin) -> Server {
    server.spec.address.clone_from(&pin.address);
    server.spec.ssh.port = pin.ssh_port;

    server
}

pub(super) fn enrollment_current(server: &Server, context: &Context) -> Result<bool> {
    let Some(status) = &server.status else {
        return Ok(false);
    };

    Ok(status.phase == "Ready"
        && status.enrolled_revision.as_ref()
            == Some(&enrollment_revision(server, &context.resources.image)?))
}

pub(super) fn request_for(
    server: &Server,
    operation: Operation,
    address: Ipv4Addr,
    pin: Option<&HostPin>,
) -> Request {
    Request {
        operation,
        address,
        ssh_user: server.spec.ssh.user.clone(),
        ssh_port: server.spec.ssh.port,
        server_uid: server.uid().unwrap_or_default(),
        publication: None,
        server_config: None,
        server_certificate: None,
        server_private_key: None,
        generation: None,
        reservation: None,
        expected_known_hosts: pin.map(|p| p.known_hosts.clone()),
    }
}

pub(super) fn enrollment_revision(server: &Server, image: &str) -> Result<String> {
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(&json!({
        "image": image,
        "address": server.spec.address,
        "ssh": server.spec.ssh,
        "request": server.annotations().get("tunnellb.io/re-enroll")
    }))?)))
}

async fn pinned_status(
    server: &Server,
    context: &Context,
    pin: &HostPin,
    installed: bool,
) -> Result<()> {
    let (phase, reason, message) = if installed {
        (
            "Ready",
            "Enrolled",
            "Edge runtime installed and SSH host key pinned.",
        )
    } else {
        (
            "Pending",
            "HostKeyPinned",
            "First-seen host key persisted. Installation will verify this key.",
        )
    };
    let mut status = server.status.clone().unwrap_or_default();
    status.host_pin_digest = Some(pin.digest());

    if installed && !enrollment_current(server, context)? {
        status.last_enrollment_time = Some(k8s_openapi::jiff::Timestamp::now().to_string());
        status.enrolled_revision = Some(enrollment_revision(server, &context.resources.image)?);
    }

    write_status(server, context, status, phase, reason, message).await
}

pub(super) async fn server_status(
    server: &Server,
    context: &Context,
    phase: &str,
    reason: &str,
    message: &str,
) -> Result<()> {
    write_status(
        server,
        context,
        server.status.clone().unwrap_or_default(),
        phase,
        reason,
        message,
    )
    .await
}

async fn write_status(
    server: &Server,
    context: &Context,
    mut status: ServerStatus,
    phase: &str,
    reason: &str,
    message: &str,
) -> Result<()> {
    status.observed_generation = server.metadata.generation.unwrap_or(0);
    status.phase = phase.into();
    status.reason = reason.into();
    status.message = message.into();

    if server.status.as_ref() == Some(&status) {
        return Ok(());
    }

    Api::<Server>::all(context.client.clone())
        .patch_status(
            &server.name_any(),
            &PatchParams::default(),
            &Patch::Merge(json!({"metadata": {"uid": server.uid(), "resourceVersion": server.resource_version()}, "status": status})),
        )
        .await?;
    Ok(())
}
