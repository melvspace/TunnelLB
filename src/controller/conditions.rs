use std::collections::BTreeSet;

use anyhow::Result;
use k8s_openapi::api::core::v1::Service;
use kube::{
    Api, ResourceExt,
    api::{Patch, PatchParams},
};
use serde_json::{Value, json};

use super::Context;
use crate::store::PublicationRecord;

pub(super) fn published_ips(records: &[PublicationRecord]) -> Vec<String> {
    records
        .iter()
        .filter(|r| r.published)
        .map(|r| r.publication.server_address.to_string())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

pub(super) async fn service_condition(
    service: &Service,
    context: &Context,
    ready: bool,
    reason: &str,
    message: &str,
    ips: Option<Vec<String>>,
) -> Result<()> {
    patch_condition(service, context, ready, reason, message, ips).await?;

    Ok(())
}

pub(super) async fn patch_condition(
    service: &Service,
    context: &Context,
    ready: bool,
    reason: &str,
    message: &str,
    ips: Option<Vec<String>>,
) -> Result<bool> {
    let state = if ready { "True" } else { "False" };
    let previous = service
        .status
        .as_ref()
        .and_then(|s| s.conditions.as_ref())
        .and_then(|cs| cs.iter().find(|c| c.type_ == "TunnelLBReady"));
    let transition = previous
        .filter(|c| c.status == state)
        .map(|c| c.last_transition_time.0.to_string())
        .unwrap_or_else(|| k8s_openapi::jiff::Timestamp::now().to_string());
    let mut conditions: Vec<Value> = service
        .status
        .as_ref()
        .and_then(|s| s.conditions.as_ref())
        .into_iter()
        .flatten()
        .filter(|c| c.type_ != "TunnelLBReady")
        .map(serde_json::to_value)
        .collect::<std::result::Result<_, _>>()?;
    let mut condition = json!({
        "type": "TunnelLBReady",
        "status": state,
        "reason": reason,
        "message": message,
        "lastTransitionTime": transition,
    });

    // Core Services commonly have no generation. Kubernetes omits a zero
    // observedGeneration, so asking for it would trigger a patch on every poll.
    if let Some(generation) = service.metadata.generation.filter(|value| *value > 0) {
        condition["observedGeneration"] = json!(generation);
    }

    conditions.push(condition);
    let mut status = json!({"conditions": conditions});

    let has_ingress = service
        .status
        .as_ref()
        .and_then(|status| status.load_balancer.as_ref())
        .and_then(|load_balancer| load_balancer.ingress.as_ref())
        .is_some_and(|ingress| !ingress.is_empty());

    if let Some(ips) = ips
        && (has_ingress || !ips.is_empty())
    {
        let ingress = ips
            .into_iter()
            .map(|ip| json!({"ip": ip, "ipMode": "Proxy"}))
            .collect::<Vec<_>>();
        status["loadBalancer"] = json!({"ingress": ingress});
    }

    let current = serde_json::to_value(&service.status)?;

    if status.as_object().is_some_and(|fields| {
        fields
            .iter()
            .all(|(key, value)| current.get(key) == Some(value))
    }) {
        return Ok(false);
    }

    let api: Api<Service> = Api::namespaced(
        context.client.clone(),
        &service.namespace().unwrap_or_default(),
    );
    api.patch_status(
        &service.name_any(),
        &PatchParams::apply("tunnellb"),
        &Patch::Merge(json!({
            "metadata": {
                "uid": service.uid(),
                "resourceVersion": service.resource_version(),
            },
            "status": status,
        })),
    )
    .await?;

    Ok(true)
}
