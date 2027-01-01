//! Reconcile in preflight/create/attach order with guarded, credential-safe API calls.

use std::fmt::Debug;

use anyhow::{Result, anyhow, ensure};
use k8s_openapi::{
    api::{
        batch::v1::Job,
        core::v1::{Pod, Secret},
        networking::v1::NetworkPolicy,
    },
    apimachinery::pkg::apis::meta::v1::OwnerReference,
};
use kube::{
    Api, Client, Resource, ResourceExt,
    api::{ListParams, Patch, PatchParams, PostParams},
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::json;

use super::{
    State,
    artifacts::{Artifacts, verify_job, verify_policy, verify_secret},
    identity::{Identity, JOB_UID, KIND_LABEL, job_reference},
    outcome::{Phase, phase, result},
    schedule::{self, Checks},
};
use crate::{api, provision, resources};

/// Advance an operation once. Kubernetes owns execution, retries, and deadlines.
pub async fn run(
    client: &Client,
    options: &resources::ResourceOptions,
    server: &api::Server,
    request: &provision::Request,
    revision: &str,
) -> Result<State> {
    // Keep the worker's Kubernetes objects off the stack of every nested
    // publication cleanup, reservation and enrollment future.
    Box::pin(reconcile(
        client,
        options,
        server,
        request,
        revision,
        Checks::Once,
    ))
    .await
}

pub(crate) async fn reconcile(
    client: &Client,
    options: &resources::ResourceOptions,
    server: &api::Server,
    request: &provision::Request,
    revision: &str,
    checks: Checks,
) -> Result<State> {
    let jobs = Api::<Job>::namespaced(client.clone(), &options.namespace);
    let initial = Artifacts::new(options, server, request, revision)?;
    let series = initial.identity.hash.clone();
    let (attempt, observed) = schedule::select(&jobs, &initial.identity).await?;
    let artifacts = if attempt == Default::default() {
        initial
    } else {
        Artifacts::for_attempt(options, server, request, revision, attempt)?
    };
    let Some(job) = ensure_job(client, &jobs, artifacts, observed).await? else {
        return Ok(State::Pending);
    };

    if phase(&job) == Phase::Pending {
        return Ok(State::Pending);
    }

    let pods = Api::<Pod>::namespaced(client.clone(), &options.namespace);
    let state = observe(&pods, server, request, &job).await?;

    if let Some(next) = attempt.follow_up(&job, &state, checks, &series)? {
        let retry = Artifacts::for_attempt(options, server, request, revision, next)?;
        ensure_job(client, &jobs, retry, None).await?;
    }

    Ok(state)
}

async fn ensure_job(
    client: &Client,
    jobs: &Api<Job>,
    artifacts: Artifacts,
    observed: Option<Job>,
) -> Result<Option<Job>> {
    let Artifacts {
        identity,
        job: wanted_job,
        secret: wanted_secret,
        policy: wanted_policy,
    } = artifacts;
    let namespace = &identity.namespace;
    let secrets: Api<Secret> = Api::namespaced(client.clone(), namespace);
    let policies: Api<NetworkPolicy> = Api::namespaced(client.clone(), namespace);
    // Preflight every existing artifact before making any change.
    let existing_job = match observed {
        Some(job) => Some(job),
        None => get(jobs, &identity.name).await?,
    };
    let existing_secret = get(&secrets, &identity.name).await?;
    let existing_policy = get(&policies, &identity.name).await?;
    let job_owner = existing_job.as_ref().map(job_reference).transpose()?;

    if let Some(job) = &existing_job {
        verify_job(job, &wanted_job, &identity)?;
    }

    if let Some(secret) = &existing_secret {
        verify_secret(secret, &wanted_secret, &identity, job_owner.as_ref())?;
    }

    if let Some(policy) = &existing_policy {
        verify_policy(policy, &wanted_policy, &identity, job_owner.as_ref())?;
    }

    if [
        &existing_job.as_ref().map(|v| &v.metadata),
        &existing_secret.as_ref().map(|v| &v.metadata),
        &existing_policy.as_ref().map(|v| &v.metadata),
    ]
    .iter()
    .any(|m| m.is_some_and(|m| m.deletion_timestamp.is_some()))
    {
        return Ok(None);
    }

    if existing_job.is_none() && server_has_pending_job(jobs, &identity).await? {
        return Ok(None);
    }

    let secret = create_if_absent(&secrets, &wanted_secret, existing_secret).await?;
    verify_secret(&secret, &wanted_secret, &identity, job_owner.as_ref())?;
    let policy = create_if_absent(&policies, &wanted_policy, existing_policy).await?;
    verify_policy(&policy, &wanted_policy, &identity, job_owner.as_ref())?;
    // The egress policy and immutable request exist before a Pod can start.
    let job = create_if_absent(jobs, &wanted_job, existing_job).await?;
    verify_job(&job, &wanted_job, &identity)?;
    let owner = job_reference(&job)?;
    attach_to_job(&secrets, secret, &identity, &owner, |secret| {
        verify_secret(secret, &wanted_secret, &identity, Some(&owner))
    })
    .await?;
    attach_to_job(&policies, policy, &identity, &owner, |policy| {
        verify_policy(policy, &wanted_policy, &identity, Some(&owner))
    })
    .await?;

    Ok(Some(job))
}

async fn observe(
    pods: &Api<Pod>,
    server: &api::Server,
    request: &provision::Request,
    job: &Job,
) -> Result<State> {
    let name = job.name_any();
    let mut candidates = Vec::new();
    for label in ["batch.kubernetes.io/job-name", "job-name"] {
        let list = pods
            .list(&ListParams::default().labels(&format!("{label}={}", name)))
            .await
            .map_err(|e| api_error("list SSH worker Pods", e))?;
        for pod in list {
            if !candidates.iter().any(|p: &Pod| p.uid() == pod.uid()) {
                candidates.push(pod);
            }
        }
    }

    let state = result(request, job, &candidates);

    if !matches!(state, State::Pending)
        && crate::metrics::first_completion(&job.uid().unwrap_or(name))
    {
        let operation = match request.operation {
            provision::Operation::Enroll => "enroll",
            provision::Operation::Reserve => "reserve",
            provision::Operation::Apply => "apply",
            provision::Operation::Remove => "remove",
            provision::Operation::Uninstall => "uninstall",
        };
        let reason = match &state {
            State::Failed(failure) => failure.reason(),
            _ => "none",
        };
        let workers: Vec<_> = candidates
            .iter()
            .filter_map(|pod| super::outcome::worker(job, pod))
            .collect();
        let seconds = workers.iter().map(|worker| worker_seconds(worker)).sum();

        for worker in &workers {
            let reason = if worker.exit_code == 0 {
                "none"
            } else {
                worker
                    .message
                    .as_deref()
                    .filter(|m| m.len() <= 4096)
                    .and_then(|m| serde_json::from_str::<provision::FailureOutcome>(m).ok())
                    .map_or("SSHFailed", |f| f.error.reason())
            };
            crate::metrics::add(
                "tunnellb_ssh_attempts_total",
                &[("operation", operation), ("reason", reason)],
                1.0,
            );
        }

        crate::metrics::operation("ssh", operation, reason, seconds);
        tracing::info!(operation, server = %server.name_any(), publication = request.publication.as_ref().map(|p| p.id.as_str()).unwrap_or(""), service_namespace = request.publication.as_ref().map(|p| p.service.namespace.as_str()).unwrap_or(""), service = request.publication.as_ref().map(|p| p.service.name.as_str()).unwrap_or(""), reason, duration_seconds = seconds, "SSH operation completed");

        if operation == "enroll" && reason == "none" && request.expected_known_hosts.is_some() {
            crate::metrics::set(
                "tunnellb_last_enrollment_success_timestamp_seconds",
                &[("server", &server.name_any())],
                crate::metrics::now(),
            );
        }
    }

    Ok(state)
}

pub(super) fn worker_seconds(worker: &k8s_openapi::api::core::v1::ContainerStateTerminated) -> f64 {
    let (Some(start), Some(finish)) = (&worker.started_at, &worker.finished_at) else {
        return 0.0;
    };

    finish.0.duration_since(start.0).as_secs_f64().max(0.0)
}

/// A pending Job blocks new requests for this Server incarnation across
/// publications and revisions. Existing desired Jobs must still be polled.
async fn server_has_pending_job(jobs: &Api<Job>, identity: &Identity) -> Result<bool> {
    let selector = format!(
        "{}=tunnellb,{KIND_LABEL}=ssh-job,{}={}",
        api::MANAGED_LABEL,
        api::SERVER_LABEL,
        identity.server
    );
    operations_running(
        jobs,
        &selector,
        &identity.namespace,
        &identity.server,
        &identity.server_uid,
    )
    .await
}

pub(crate) async fn operations_running(
    jobs: &Api<Job>,
    selector: &str,
    namespace: &str,
    server_name: &str,
    server_uid: &str,
) -> Result<bool> {
    let listed = jobs
        .list(&ListParams::default().labels(selector))
        .await
        .map_err(|error| api_error("list SSH Jobs", error))?;

    Ok(listed.items.iter().any(|job| {
        let Some(candidate) = Identity::from_metadata(&job.metadata, namespace) else {
            return false;
        };

        candidate.server == server_name
            && candidate.server_uid == server_uid
            && candidate.verify(&job.metadata, None).is_ok()
            && phase(job) == Phase::Pending
    }))
}

// Do not retain the original error as an anyhow source: admission errors can
// contain the submitted Secret, and transport/parser errors can include bodies.
pub(super) fn api_error(action: &str, error: kube::Error) -> anyhow::Error {
    match error {
        kube::Error::Api(response) => {
            anyhow!("{action} failed (Kubernetes HTTP {})", response.code)
        }

        _ => anyhow!("{action} failed (Kubernetes transport error)"),
    }
}

pub(super) async fn get<K>(api: &Api<K>, name: &str) -> Result<Option<K>>
where
    K: Clone + DeserializeOwned + Debug,
{
    api.get_opt(name)
        .await
        .map_err(|e| api_error("read SSH artifact", e))
}

async fn create_if_absent<K>(api: &Api<K>, desired: &K, existing: Option<K>) -> Result<K>
where
    K: Clone + DeserializeOwned + Serialize + Debug + Resource<DynamicType = ()>,
{
    if let Some(existing) = existing {
        return Ok(existing);
    }

    match api.create(&PostParams::default(), desired).await {
        Ok(created) => Ok(created),
        Err(kube::Error::Api(response)) if response.code == 409 => get(api, &desired.name_any())
            .await?
            .ok_or_else(|| anyhow!("SSH artifact disappeared after a creation conflict")),
        Err(error) => Err(api_error("create SSH artifact", error)),
    }
}

pub(super) async fn attach_to_job<K>(
    api: &Api<K>,
    mut artifact: K,
    id: &Identity,
    job: &OwnerReference,
    verify: impl Fn(&K) -> Result<()>,
) -> Result<()>
where
    K: Clone + DeserializeOwned + Serialize + Debug + Resource<DynamicType = ()>,
{
    for _ in 0..3 {
        verify(&artifact)?;
        ensure!(
            artifact.meta().deletion_timestamp.is_none(),
            "SSH artifact is being deleted"
        );

        if artifact
            .meta()
            .annotations
            .as_ref()
            .and_then(|a| a.get(JOB_UID))
            == Some(&job.uid)
        {
            return Ok(());
        }

        let uid = artifact
            .uid()
            .ok_or_else(|| anyhow!("SSH artifact has no UID"))?;
        let version = artifact
            .resource_version()
            .ok_or_else(|| anyhow!("SSH artifact has no resource version"))?;
        let patch = json!({"metadata": {
            "uid": uid, "resourceVersion": version,
            "ownerReferences": [job], "annotations": { JOB_UID: job.uid }
        }});
        match api
            .patch(&id.name, &PatchParams::default(), &Patch::Merge(patch))
            .await
        {
            Ok(updated) => {
                verify(&updated)?;
                ensure!(
                    updated
                        .meta()
                        .annotations
                        .as_ref()
                        .and_then(|a| a.get(JOB_UID))
                        == Some(&job.uid),
                    "SSH artifact Job owner was not recorded"
                );

                return Ok(());
            }

            Err(kube::Error::Api(response)) if response.code == 409 => {
                let updated = get(api, &id.name).await?.ok_or_else(|| {
                    anyhow!("SSH artifact disappeared while setting its Job owner")
                })?;
                ensure!(
                    updated.uid().as_deref() == Some(&uid),
                    "SSH artifact changed identity"
                );
                artifact = updated;
            }

            Err(error) => return Err(api_error("set SSH artifact Job owner", error)),
        }
    }

    Err(anyhow!(
        "SSH artifact ownership changed concurrently; retry reconciliation"
    ))
}
