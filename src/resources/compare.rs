use std::collections::BTreeMap;

use anyhow::Result;
use k8s_openapi::{
    api::{
        apps::v1::Deployment,
        batch::v1::Job,
        core::v1::{PodTemplateSpec, Secret},
        networking::v1::{NetworkPolicy, NetworkPolicyPeer, NetworkPolicyPort, NetworkPolicySpec},
    },
    apimachinery::pkg::apis::meta::v1::LabelSelector,
};
use serde::Serialize;
use serde_json::Value;

/// Compare effective configuration after API defaulting. Ownership and the
/// observed resource version are checked separately by the caller.
pub(crate) trait Configuration: Serialize {
    fn matches(&self, desired: &Self) -> Result<bool>;

    fn merge_patch(&self, desired: &Self) -> Result<Value> {
        Ok(serde_json::to_value(desired)?)
    }
}

impl Configuration for Secret {
    fn matches(&self, desired: &Self) -> Result<bool> {
        Ok(self.type_ == desired.type_ && contains_serialized(&self.data, &desired.data)?)
    }
}

impl Configuration for NetworkPolicy {
    fn matches(&self, desired: &Self) -> Result<bool> {
        Ok(normalized_policy(self.spec.clone()) == normalized_policy(desired.spec.clone()))
    }

    fn merge_patch(&self, desired: &Self) -> Result<Value> {
        let mut patch = serde_json::to_value(desired)?;
        let current = self
            .spec
            .as_ref()
            .and_then(|spec| spec.pod_selector.as_ref());

        // Merge patch replaces rule arrays, but retains unmentioned selector
        // fields. Remove stale constraints so the policy still selects the Pod.
        if let Some(selector) = current {
            let target = &mut patch["spec"]["podSelector"];

            if selector.match_expressions.is_some() && target.get("matchExpressions").is_none() {
                target["matchExpressions"] = Value::Null;
            }

            for key in selector
                .match_labels
                .iter()
                .flat_map(|labels| labels.keys())
            {
                if target["matchLabels"].get(key).is_none() {
                    target["matchLabels"][key] = Value::Null;
                }
            }
        }

        Ok(patch)
    }
}

impl Configuration for Deployment {
    fn matches(&self, desired: &Self) -> Result<bool> {
        let normalize = |deployment: &Self| {
            let mut spec = deployment.spec.clone()?;
            normalize_template(&mut spec.template);

            Some(spec)
        };

        contains_serialized(&normalize(self), &normalize(desired))
    }
}

impl Configuration for Job {
    fn matches(&self, desired: &Self) -> Result<bool> {
        let normalize = |job: &Self| {
            let mut spec = job.spec.clone()?;
            normalize_template(&mut spec.template);

            Some(spec)
        };

        contains_serialized(&normalize(self), &normalize(desired))
    }
}

fn normalize_template(template: &mut PodTemplateSpec) {
    if let Some(pod) = &mut template.spec {
        // These fields have an unconditional false default and are omitted by
        // the API's serializer. Do not generalize to security settings with
        // inherited or permissive defaults (e.g. automount or escalation).
        pod.host_ipc.get_or_insert(false);
        pod.host_network.get_or_insert(false);
        pod.host_pid.get_or_insert(false);

        for container in pod
            .containers
            .iter_mut()
            .chain(pod.init_containers.iter_mut().flatten())
        {
            for mount in container.volume_mounts.iter_mut().flatten() {
                mount.read_only.get_or_insert(false);
            }
        }
    }
}

fn contains_serialized<T: Serialize>(actual: &T, desired: &T) -> Result<bool> {
    Ok(contains(
        &serde_json::to_value(actual)?,
        &serde_json::to_value(desired)?,
    ))
}

fn contains(actual: &Value, expected: &Value) -> bool {
    match (actual, expected) {
        (Value::Object(a), Value::Object(e)) => e
            .iter()
            .all(|(k, v)| a.get(k).is_some_and(|a| contains(a, v))),
        (Value::Array(a), Value::Array(e)) => {
            a.len() == e.len() && a.iter().zip(e).all(|(a, e)| contains(a, e))
        }

        _ => actual == expected,
    }
}

fn normalized_policy(spec: Option<NetworkPolicySpec>) -> Option<NetworkPolicySpec> {
    let mut spec = spec?;
    omit_empty(&mut spec.ingress);
    omit_empty(&mut spec.egress);
    omit_empty(&mut spec.policy_types);

    if spec.policy_types.is_none() {
        let mut types = vec!["Ingress".into()];

        if spec.egress.is_some() {
            types.push("Egress".into());
        }

        spec.policy_types = Some(types);
    }

    spec.policy_types.as_mut().unwrap().sort();
    normalize_selector(spec.pod_selector.get_or_insert_default());

    for rule in spec.ingress.iter_mut().flatten() {
        normalize_ports(&mut rule.ports);
        normalize_peers(&mut rule.from);
    }

    for rule in spec.egress.iter_mut().flatten() {
        normalize_ports(&mut rule.ports);
        normalize_peers(&mut rule.to);
    }

    Some(spec)
}

fn omit_empty<T>(items: &mut Option<Vec<T>>) {
    if items.as_ref().is_some_and(Vec::is_empty) {
        *items = None;
    }
}

fn normalize_selector(selector: &mut LabelSelector) {
    if selector
        .match_labels
        .as_ref()
        .is_some_and(BTreeMap::is_empty)
    {
        selector.match_labels = None;
    }

    omit_empty(&mut selector.match_expressions);
}

fn normalize_ports(ports: &mut Option<Vec<NetworkPolicyPort>>) {
    omit_empty(ports);

    for port in ports.iter_mut().flatten() {
        port.protocol.get_or_insert_with(|| "TCP".into());
    }
}

fn normalize_peers(peers: &mut Option<Vec<NetworkPolicyPeer>>) {
    omit_empty(peers);

    for peer in peers.iter_mut().flatten() {
        if let Some(selector) = &mut peer.pod_selector {
            normalize_selector(selector);
        }

        if let Some(selector) = &mut peer.namespace_selector {
            normalize_selector(selector);
        }

        if let Some(block) = &mut peer.ip_block {
            omit_empty(&mut block.except);
        }

        // A missing namespace/pod selector and an explicit empty selector have
        // different scopes. Preserve the selector's presence.
    }
}
