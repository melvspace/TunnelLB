//! Build immutable request artifacts and compare their effective Kubernetes configuration.

use std::{collections::BTreeMap, net::SocketAddrV4};

use crate::resources::Configuration;
use anyhow::{Context, Result, anyhow, ensure};
use k8s_openapi::{
    ByteString,
    api::{batch::v1::Job, core::v1::Secret, networking::v1::NetworkPolicy},
    apimachinery::pkg::apis::meta::v1::OwnerReference,
};
use kube::ResourceExt;

use super::{
    identity::{Identity, request_hash},
    schedule::Attempt,
};
use crate::{api, provision, resources};

pub(super) struct Artifacts {
    pub(super) identity: Identity,
    pub(super) job: Job,
    pub(super) secret: Secret,
    pub(super) policy: NetworkPolicy,
}

impl Artifacts {
    /// Validate the Server scope before embedding credentials. Names bind the
    /// exact serialized request and revision; credentials never enter metadata.
    pub(super) fn new(
        options: &resources::ResourceOptions,
        server: &api::Server,
        request: &provision::Request,
        revision: &str,
    ) -> Result<Self> {
        Self::for_attempt(options, server, request, revision, Attempt::default())
    }

    pub(super) fn for_attempt(
        options: &resources::ResourceOptions,
        server: &api::Server,
        request: &provision::Request,
        revision: &str,
        attempt: Attempt,
    ) -> Result<Self> {
        ensure!(
            server.uid().as_deref() == Some(request.server_uid.as_str())
                && server.spec.address == request.address.to_string()
                && server.spec.ssh.user == request.ssh_user
                && server.spec.ssh.port == request.ssh_port,
            "SSH request does not match its Server"
        );

        if let Some(publication) = &request.publication {
            ensure!(
                publication.server_uid == request.server_uid
                    && publication.server_name == server.name_any()
                    && publication.server_address.to_string() == server.spec.address,
                "SSH publication does not match its Server"
            );
        }

        let control_port = match request.operation {
            provision::Operation::Apply => {
                let publication = request
                    .publication
                    .as_ref()
                    .context("SSH Apply requires a publication")?;
                ensure!(
                    publication.control_port != 0,
                    "SSH Apply requires a nonzero publication control port"
                );
                ensure!(
                    publication.control_port != request.ssh_port
                        && publication
                            .service
                            .ports
                            .iter()
                            .all(|port| port.port != publication.control_port),
                    "SSH Apply control port cannot overlap SSH or any numeric public port"
                );

                Some(publication.control_port)
            }
            provision::Operation::Enroll
            | provision::Operation::Reserve
            | provision::Operation::Remove
            | provision::Operation::Uninstall => None,
        };

        let request_bytes =
            serde_json::to_vec(request).map_err(|_| anyhow!("could not serialize SSH request"))?;
        let key = &server.spec.ssh.private_key_secret_ref;
        let worker_revision = serde_json::to_string(&(
            revision,
            key,
            &options.image,
            &options.pull_policy,
            &options.service_account,
        ))?;
        let series = request_hash(&request_bytes, &worker_revision);
        let hash = attempt.hash(&series);
        let name = format!("job-{}", &hash[..32]);
        let identity = Identity {
            namespace: options.namespace.clone(),
            name,
            server: server.name_any(),
            server_uid: request.server_uid.clone(),
            publication: request.publication.as_ref().map(|p| p.id.clone()),
            hash,
        };

        let address = SocketAddrV4::new(request.address, request.ssh_port);
        let mut job = resources::ssh_job(
            &identity.name,
            address,
            control_port,
            &identity.name,
            &key.name,
            &key.key,
            options,
        );
        let mut policy = resources::ssh_policy(&identity.name, address, control_port, options);
        identity.stamp(&mut job.metadata);
        attempt.stamp(&mut job, &series);
        identity.stamp(&mut policy.metadata);

        if let Some(template) = job.spec.as_mut().and_then(|s| s.template.metadata.as_mut()) {
            // Keep the builder's selector labels while exposing the operation's scope.
            template
                .labels
                .get_or_insert_default()
                .extend(identity.labels());
        }

        let mut secret = Secret {
            immutable: Some(true),
            type_: Some("Opaque".into()),
            data: Some(BTreeMap::from([(
                "request.json".into(),
                ByteString(request_bytes),
            )])),
            ..Default::default()
        };

        identity.stamp(&mut secret.metadata);

        Ok(Self {
            identity,
            job,
            secret,
            policy,
        })
    }
}

pub(super) fn verify_job(actual: &Job, wanted: &Job, identity: &Identity) -> Result<()> {
    identity.verify(&actual.metadata, None)?;
    ensure!(
        actual
            .matches(wanted)
            .map_err(|_| anyhow!("could not inspect SSH Job"))?,
        "SSH Job configuration mismatch"
    );

    Ok(())
}

pub(super) fn verify_secret(
    actual: &Secret,
    wanted: &Secret,
    id: &Identity,
    job: Option<&OwnerReference>,
) -> Result<()> {
    id.verify(&actual.metadata, job)?;
    ensure!(
        actual.immutable == Some(true)
            && actual.data == wanted.data
            && actual.type_ == wanted.type_,
        "SSH request Secret configuration mismatch"
    );
    Ok(())
}

pub(super) fn verify_policy(
    actual: &NetworkPolicy,
    wanted: &NetworkPolicy,
    id: &Identity,
    job: Option<&OwnerReference>,
) -> Result<()> {
    id.verify(&actual.metadata, job)?;
    ensure!(
        actual.matches(wanted)?,
        "SSH NetworkPolicy configuration mismatch"
    );
    Ok(())
}
