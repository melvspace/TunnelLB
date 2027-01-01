//! Stop connectors before revoking remote credentials or releasing sockets.

use anyhow::{Result, ensure};
use k8s_openapi::api::{
    apps::v1::{Deployment, ReplicaSet},
    batch::v1::Job,
    core::v1::{Pod, Secret},
    networking::v1::NetworkPolicy,
};
use kube::{Api, ResourceExt, api::ListParams};

use super::{
    Context,
    kubernetes::delete_owned,
    server::{pinned_server, request_for, verify_pin},
};
use crate::{
    api::{MANAGED_LABEL, PUBLICATION_LABEL, Publication, Server},
    jobs::{self, State},
    provision::Operation,
    store::PublicationRecord,
    validation,
};

pub(super) async fn terminate_connector(
    publication: &Publication,
    context: &Context,
) -> Result<bool> {
    delete_owned(
        &context.api::<Deployment>(),
        &publication.id,
        Some(&publication.id),
    )
    .await?;
    let pods: Api<Pod> = context.api();
    let list = pods
        .list(&ListParams::default().labels(&format!(
            "{MANAGED_LABEL}=tunnellb,{PUBLICATION_LABEL}={}",
            publication.id
        )))
        .await?;
    let mut stopped = context
        .api::<Deployment>()
        .get_opt(&publication.id)
        .await?
        .is_none();
    stopped &= context
        .api::<ReplicaSet>()
        .list(&ListParams::default().labels(&format!(
            "{MANAGED_LABEL}=tunnellb,{PUBLICATION_LABEL}={}",
            publication.id
        )))
        .await?
        .items
        .is_empty();
    for pod in list {
        // SSH workers carry the publication label too; never treat their life
        // cycle as a connector or terminate the cleanup operation itself.
        if !pod
            .spec
            .as_ref()
            .is_some_and(|s| s.containers.iter().any(|c| c.name == "connector"))
        {
            continue;
        }

        let terminal = pod
            .status
            .as_ref()
            .and_then(|s| s.phase.as_deref())
            .is_some_and(|p| matches!(p, "Succeeded" | "Failed"));

        if !terminal {
            stopped = false;

            if pod.metadata.deletion_timestamp.is_none() {
                delete_owned(&pods, &pod.name_any(), Some(&publication.id)).await?;
            }
        }
    }

    Ok(stopped)
}

pub(super) async fn terminate_connectors(
    records: &[PublicationRecord],
    context: &Context,
) -> Result<bool> {
    stop_all(records, |record| {
        terminate_connector(&record.publication, context)
    })
    .await
}

pub(super) async fn cleanup_publications(
    records: &[PublicationRecord],
    context: &Context,
    abandon: bool,
) -> Result<bool> {
    stop_all(records, |record| {
        cleanup_publication(record, context, abandon)
    })
    .await
}

/// Report an error only after attempting every replica. An unreachable
/// machine or a failed local delete cannot delay revocation on siblings.
async fn stop_all<'a, F>(
    records: &'a [PublicationRecord],
    stop: impl Fn(&'a PublicationRecord) -> F,
) -> Result<bool>
where
    F: Future<Output = Result<bool>>,
{
    let mut complete = true;
    let mut failure = None;

    for record in records {
        match stop(record).await {
            Ok(cleaned) => complete &= cleaned,
            Err(error) => failure = Some(error),
        }
    }

    if let Some(error) = failure {
        return Err(error);
    }

    Ok(complete)
}

pub(super) async fn cleanup_publication(
    record: &PublicationRecord,
    context: &Context,
    abandon: bool,
) -> Result<bool> {
    if !record.removing {
        let mut removing = record.clone();
        removing.removing = true;
        context.store.save_record(&removing).await?;
    }

    if !revoke_generation(record, context, abandon).await? {
        return Ok(false);
    }

    let publication = &record.publication;
    context
        .store
        .release(&publication.server_uid, &publication.id)
        .await?;
    context.store.delete_record(&publication.id).await?;

    Ok(true)
}

pub(super) async fn rotate_credentials(
    record: &mut PublicationRecord,
    context: &Context,
) -> Result<()> {
    if !record.rotating_credentials {
        record.rotating_credentials = true;
        context.store.save_record(record).await?;
    }

    if revoke_generation(record, context, false).await? {
        context.store.finish_rotation(record).await?;
    }

    Ok(())
}

async fn revoke_generation(
    record: &PublicationRecord,
    context: &Context,
    abandon: bool,
) -> Result<bool> {
    let publication = &record.publication;

    if !terminate_connector(publication, context).await? {
        return Ok(false);
    }

    let selector = format!("{PUBLICATION_LABEL}={}", publication.id);

    if remote_operations_running(
        context,
        &selector,
        &publication.server_name,
        &publication.server_uid,
    )
    .await?
    {
        return Ok(false);
    }

    if !abandon && record.credential_generation.is_some() {
        let pin = context
            .store
            .pin(&publication.server_uid)
            .await?
            .ok_or_else(|| jobs::Failure::from(crate::provision::Diagnostic::HostPinMissing))?;
        ensure!(
            pin.address == publication.server_address.to_string(),
            "publication does not match the pinned host"
        );

        let mut server = Server::new(&publication.server_name, record.server_spec.clone());
        server.metadata.uid = Some(publication.server_uid.clone());

        if let Some(live) = Api::<Server>::all(context.client.clone())
            .get_opt(&publication.server_name)
            .await?
            && live.uid() == server.uid()
        {
            verify_pin(&live, &pin)?;

            if validation::validate_ssh(&live.spec.ssh).is_ok() {
                server.spec.ssh = live.spec.ssh;
            }
        }

        let server = pinned_server(server, &pin);
        let mut request = request_for(
            &server,
            Operation::Remove,
            publication.server_address,
            Some(&pin),
        );
        request.publication = Some(publication.clone());
        request.generation = record.credential_generation.clone();
        match jobs::run(
            &context.client,
            &context.resources,
            &server,
            &request,
            "remove",
        )
        .await?
        {
            State::Pending => return Ok(false),
            State::Failed(error) => return Err(error.into()),
            State::Complete(_) => {}
        }
    }

    ensure!(
        abandon || record.credential_generation.is_some() || record.applied_hash.is_none(),
        "missing generation for an applied publication"
    );
    jobs::cleanup(
        &context.client,
        &context.config.namespace,
        &selector,
        &publication.server_uid,
    )
    .await?;
    delete_owned(
        &context.api::<Secret>(),
        &format!("client-{}", publication.id),
        Some(&publication.id),
    )
    .await?;
    delete_owned(
        &context.api::<NetworkPolicy>(),
        &publication.id,
        Some(&publication.id),
    )
    .await?;
    context.store.delete_credentials(publication).await?;

    Ok(true)
}

pub(super) async fn remote_operations_running(
    context: &Context,
    selector: &str,
    server_name: &str,
    server_uid: &str,
) -> Result<bool> {
    jobs::operations_running(
        &context.api::<Job>(),
        &format!("{MANAGED_LABEL}=tunnellb,tunnellb.io/kind=ssh-job,{selector}"),
        &context.config.namespace,
        server_name,
        server_uid,
    )
    .await
}
