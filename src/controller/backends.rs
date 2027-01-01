use anyhow::Result;
use k8s_openapi::api::{
    core::v1::{Pod, Service},
    discovery::v1::EndpointSlice,
};
use kube::{Api, api::ListParams};

use super::Context;
use crate::{
    api::{BackendPort, ServiceRequest},
    validation,
};

/// An ordinary API outage leaves the approved configuration alone. After a
/// stale reference, only a fresh verified snapshot can resolve the mismatch.
pub(super) async fn verified_backends(
    service: &Service,
    request: &ServiceRequest,
    context: &Context,
) -> Result<Vec<BackendPort>> {
    let slices = Api::<EndpointSlice>::namespaced(context.client.clone(), &request.namespace);
    let pods = Api::<Pod>::namespaced(context.client.clone(), &request.namespace);
    let params =
        ListParams::default().labels(&format!("kubernetes.io/service-name={}", request.name));
    let read = async || {
        let slices = slices.list(&params).await?;
        let pods = pods.list(&ListParams::default()).await?;

        validation::validate_backends(request, service, &slices.items, &pods.items)
    };

    match read().await {
        Err(stale) if stale.is::<validation::StalePodReference>() => match read().await {
            Err(error) if error.is::<kube::Error>() => Err(stale),
            verified => verified,
        },
        result => result,
    }
}
