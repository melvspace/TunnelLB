use crate::{api::Server, resources::ResourceOptions, store::Store};
use anyhow::{Result, ensure};
use clap::Args;
use futures::StreamExt;
use k8s_openapi::api::{
    core::v1::{Namespace, Pod, Service},
    discovery::v1::EndpointSlice,
};
use kube::{
    Api, Client, Resource, ResourceExt,
    api::ListParams,
    runtime::{Controller, controller::Action, reflector::ObjectRef, watcher},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::Mutex;

mod health;
mod kubernetes;
mod publication;
mod reservation;
mod server;
mod service;
use health::serve_health;
use publication::cleanup_publication;
pub use publication::publication_id;
use server::reconcile_server;
use service::{is_managed, reconcile_service};

#[derive(Args, Clone, Debug)]
pub struct Config {
    #[arg(
        long,
        env = "TUNNELLB_METRICS_ADDRESS",
        default_value = "127.0.0.1:9090"
    )]
    pub metrics_address: SocketAddr,
    #[arg(
        long,
        env = "TUNNELLB_CONNECTOR_METRICS_ADDRESS",
        default_value = "0.0.0.0:9090"
    )]
    pub connector_metrics_address: SocketAddr,
    #[arg(long, env = "TUNNELLB_NAMESPACE", default_value = "tunnellb-system")]
    pub namespace: String,
    #[arg(
        long,
        env = "TUNNELLB_IMAGE",
        default_value = concat!("ghcr.io/melvspace/tunnellb:", env!("CARGO_PKG_VERSION"))
    )]
    pub image: String,
    #[arg(
        long,
        env = "TUNNELLB_IMAGE_PULL_POLICY",
        default_value = "IfNotPresent"
    )]
    pub image_pull_policy: String,
    #[arg(
        long,
        env = "TUNNELLB_WORKER_SERVICE_ACCOUNT",
        default_value = "tunnellb-worker"
    )]
    pub worker_service_account: String,
    #[arg(long, env = "TUNNELLB_ALLOW_PRIVATE_SERVERS", default_value_t = false)]
    pub allow_private_servers: bool,
    #[arg(long, env = "TUNNELLB_REQUEUE_SECONDS", default_value_t = 10)]
    pub requeue_seconds: u64,
    #[arg(long, env = "TUNNELLB_HEALTH_ADDRESS", default_value = "0.0.0.0:8080")]
    pub health_address: SocketAddr,
}

struct Context {
    client: Client,
    store: Store,
    config: Config,
    resources: ResourceOptions,
    // The chart runs one replica. Serializing both controllers makes multi-step
    // local transitions deterministic; persisted ledgers additionally use CAS.
    serial: Mutex<()>,
}

#[derive(Debug, thiserror::Error)]
#[error("reconciliation failed; see the resource's TunnelLB condition")]
struct ReconcileError;

pub async fn run(config: Config) -> Result<()> {
    ensure!(
        config.requeue_seconds > 0,
        "requeue seconds must be positive"
    );
    let metrics = crate::metrics::listen(config.metrics_address).await?;
    let client = Client::try_default().await?;
    let context = Arc::new(Context {
        store: Store::new(client.clone(), config.namespace.clone()),
        resources: ResourceOptions {
            metrics_address: config.connector_metrics_address,
            namespace: config.namespace.clone(),
            image: config.image.clone(),
            pull_policy: config.image_pull_policy.clone(),
            service_account: config.worker_service_account.clone(),
        },
        client: client.clone(),
        config: config.clone(),
        serial: Mutex::new(()),
    });
    // Fail startup on missing CRDs/RBAC, instead of reporting a healthy idle loop.
    Api::<Server>::all(client.clone())
        .list(&ListParams::default().limit(1))
        .await?;
    Api::<Service>::all(client.clone())
        .list(&ListParams::default().limit(1))
        .await?;
    let healthy = Arc::new(AtomicBool::new(true));
    let health = tokio::spawn(serve_health(
        config.health_address,
        healthy.clone(),
        client.clone(),
        config.namespace.clone(),
    ));

    let controller = Controller::new(
        Api::<Service>::all(client.clone()),
        watcher::Config::default(),
    );
    let service_cache = controller.store();
    let pod_cache = service_cache.clone();
    let namespace_cache = service_cache.clone();
    let server_cache = service_cache.clone();
    let services = controller
        .watches(
            Api::<EndpointSlice>::all(client.clone()),
            watcher::Config::default(),
            |slice| {
                slice
                    .labels()
                    .get("kubernetes.io/service-name")
                    .map(|name| ObjectRef::new(name).within(&slice.namespace().unwrap_or_default()))
            },
        )
        .watches(
            Api::<Pod>::all(client.clone()),
            watcher::Config::default(),
            move |pod| {
                pod_cache
                    .state()
                    .into_iter()
                    .filter(|service| is_managed(service) && service.namespace() == pod.namespace())
                    .map(|service| ObjectRef::from_obj(service.as_ref()))
                    .collect::<Vec<_>>()
            },
        )
        .watches(
            Api::<Namespace>::all(client.clone()),
            watcher::Config::default(),
            move |ns| {
                namespace_cache
                    .state()
                    .into_iter()
                    .filter(|service| {
                        is_managed(service) && {
                            service.namespace().as_deref() == Some(ns.name_any().as_str())
                        }
                    })
                    .map(|service| ObjectRef::from_obj(service.as_ref()))
                    .collect::<Vec<_>>()
            },
        )
        .watches(
            Api::<Server>::all(client.clone()),
            watcher::Config::default(),
            move |_| {
                server_cache
                    .state()
                    .into_iter()
                    .filter(|service| is_managed(service))
                    .map(|service| ObjectRef::from_obj(service.as_ref()))
                    .collect::<Vec<_>>()
            },
        )
        .shutdown_on_signal()
        .run(reconcile_service, error_policy, context.clone())
        .for_each(|result| async move {
            if result.is_err() {
                tracing::warn!("Service reconciliation will retry");
            }
        });
    let sweep = sweep_orphans(context.clone());
    let servers = Controller::new(Api::<Server>::all(client), watcher::Config::default())
        .shutdown_on_signal()
        .run(reconcile_server, error_policy, context)
        .for_each(|result| async move {
            if result.is_err() {
                tracing::warn!("Server reconciliation will retry");
            }
        });
    tokio::select! {
        _ = services => {},
        _ = servers => {},
        _ = sweep => {},
        result = health => { result??; }
        _ = metrics => { anyhow::bail!("metrics listener stopped"); }
    }

    healthy.store(false, Ordering::Relaxed);
    Ok(())
}

async fn sweep_orphans(context: Arc<Context>) {
    let mut interval = tokio::time::interval(Duration::from_secs(30));
    loop {
        interval.tick().await;
        let _lock = context.serial.lock().await;

        if sweep_once(&context).await.is_err() {
            tracing::warn!("Orphan publication cleanup will retry");
        }
    }
}

async fn sweep_once(context: &Context) -> Result<()> {
    let services = Api::<Service>::all(context.client.clone())
        .list(&ListParams::default())
        .await?;
    let servers = Api::<Server>::all(context.client.clone())
        .list(&ListParams::default())
        .await?;
    let records = context.store.records("").await?;
    let mut snapshot = observe_inventory(&servers.items, &records);

    if let Ok(pods) = context
        .api::<Pod>()
        .list(&ListParams::default().labels("app.kubernetes.io/managed-by=tunnellb"))
        .await
    {
        observe_restarts(&mut snapshot, &pods.items);
    }

    snapshot.publish();

    for record in &records {
        let service_live = services.items.iter().any(|s| {
            is_managed(s) && s.uid().as_deref() == Some(record.publication.service.uid.as_str())
        });
        let server_live = servers
            .items
            .iter()
            .any(|m| m.uid().as_deref() == Some(record.publication.server_uid.as_str()));

        if (record.removing || !service_live || !server_live)
            && cleanup_publication(record, context, false).await.is_err()
        {
            tracing::warn!(publication = %record.publication.id, "Orphan cleanup will retry");
        }
    }

    for server in &servers.items {
        let Some(uid) = server.uid() else {
            continue;
        };
        // Preserve reservation-only writes for live Services and every record
        // whose remote cleanup has not completed.
        let mut live: BTreeSet<_> = services
            .items
            .iter()
            .filter_map(ResourceExt::uid)
            .map(|service_uid| publication_id(&service_uid, &uid))
            .collect();
        live.extend(
            records
                .iter()
                .filter(|r| r.publication.server_uid == uid)
                .map(|r| r.publication.id.clone()),
        );

        if context.store.gc_allocations(&uid, &live).await.is_err() {
            tracing::warn!(server = %server.name_any(), "Allocation cleanup will retry");
        }
    }

    Ok(())
}

fn error_policy<K>(_: Arc<K>, _: &ReconcileError, context: Arc<Context>) -> Action {
    Action::requeue(Duration::from_secs(context.config.requeue_seconds))
}

impl Context {
    fn action(&self) -> Action {
        Action::requeue(Duration::from_secs(self.config.requeue_seconds))
    }

    fn api<K>(&self) -> Api<K>
    where
        K: Resource<DynamicType = (), Scope = kube::core::NamespaceResourceScope>,
    {
        Api::namespaced(self.client.clone(), &self.config.namespace)
    }

    fn revision(&self, purpose: &str) -> String {
        // Each bucket permits a fresh remote reconciliation or failed Job retry.
        // The revision is not part of connector templates, so healthy pods stay put.
        format!(
            "{}:{}:{}:{}",
            purpose,
            self.config.image,
            self.resources.pull_policy,
            k8s_openapi::jiff::Timestamp::now().as_second() / 600
        )
    }
}

#[cfg(test)]
mod tests;

fn observe_restarts(snapshot: &mut crate::metrics::Snapshot, pods: &[Pod]) {
    const RESTARTS: &str = "tunnellb_connector_subprocess_restarts";

    snapshot.clear(RESTARTS);
    let mut latest = BTreeMap::new();

    for pod in pods {
        let Some(publication) = pod.labels().get(crate::api::PUBLICATION_LABEL) else {
            continue;
        };
        let Some(status) = &pod.status else {
            continue;
        };

        if pod.metadata.deletion_timestamp.is_some()
            || matches!(status.phase.as_deref(), Some("Succeeded" | "Failed"))
        {
            continue;
        }

        let Some(connector) = status
            .container_statuses
            .iter()
            .flatten()
            .find(|container| container.name == "connector")
        else {
            continue;
        };
        let identity = (&pod.metadata.creation_timestamp, &pod.metadata.uid);
        let entry = latest.entry(publication).or_insert((identity, connector));

        if entry.0 < identity {
            *entry = (identity, connector);
        }
    }

    for (publication, (_, connector)) in latest {
        snapshot.set(
            RESTARTS,
            &[("publication", publication)],
            f64::from(connector.restart_count),
        );
    }
}

fn observe_inventory(
    servers: &[Server],
    records: &[crate::store::PublicationRecord],
) -> crate::metrics::Snapshot {
    use crate::metrics;

    let mut snapshot = metrics::inventory_snapshot();
    metrics::retain_enrollments(
        &servers
            .iter()
            .map(ResourceExt::name_any)
            .collect::<Vec<_>>(),
    );

    for server in servers {
        let ready = server.status.as_ref().is_some_and(|s| s.phase == "Ready");
        snapshot.set(
            "tunnellb_server_enrolled",
            &[("server", &server.name_any())],
            f64::from(ready),
        );
    }

    for record in records {
        let publication = &record.publication;
        let labels = [
            ("publication", publication.id.as_str()),
            ("server", publication.server_name.as_str()),
            ("service_namespace", publication.service.namespace.as_str()),
            ("service", publication.service.name.as_str()),
        ];
        snapshot.set(
            "tunnellb_publication_provisioned",
            &labels,
            f64::from(
                record.applied_hash.as_ref() == Some(&record.config_hash) && !record.removing,
            ),
        );

        for port in &publication.service.ports {
            let mut labels = labels.to_vec();
            let number = port.port.to_string();
            labels.extend([
                ("protocol", port.protocol.frp_name()),
                ("port", number.as_str()),
            ]);
            snapshot.set("tunnellb_publication_info", &labels, 1.0);
        }
    }

    snapshot
}
