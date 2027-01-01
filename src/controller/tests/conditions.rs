use super::*;
use crate::controller::{conditions::patch_condition, kubernetes::apply_owned};
use k8s_openapi::api::{apps::v1::Deployment, networking::v1::NetworkPolicy};

#[tokio::test]
async fn kubernetes_omitted_defaults_do_not_trigger_writes() {
    let record = record();
    let (context, _) = mock(vec![]);
    let desired = crate::resources::connector_deployment(
        &record.publication,
        &record.backend_ports,
        "client",
        &context.resources,
        "active",
    );
    let mut admitted = desired.clone();
    let spec = admitted
        .spec
        .as_mut()
        .unwrap()
        .template
        .spec
        .as_mut()
        .unwrap();
    spec.host_network = None;
    spec.host_pid = None;
    spec.host_ipc = None;
    let policy = crate::resources::connector_policy(
        &record.publication,
        &record.backend_ports,
        &context.resources,
    );
    let mut admitted_policy = policy.clone();
    admitted_policy.spec.as_mut().unwrap().ingress = None;
    let id = &record.publication.id;
    let (context, queue) = mock(vec![
        Exchange::get(path("deployments", id), json!(admitted)),
        Exchange::get(path("networkpolicies", id), json!(admitted_policy)),
    ]);
    apply_owned(&context.api::<Deployment>(), &desired)
        .await
        .unwrap();
    apply_owned(&context.api::<NetworkPolicy>(), &policy)
        .await
        .unwrap();

    let mut service = service();
    service.metadata.generation = None;
    service.status = Some(
        serde_json::from_value(json!({
            "conditions": [{
                "type": "TunnelLBReady", "status": "False", "reason": "Connecting",
                "message": "Pending",
                "lastTransitionTime": "2026-01-01T00:00:00Z",
            }],
            "loadBalancer": {},
        }))
        .unwrap(),
    );
    let changed = patch_condition(
        &service,
        &context,
        false,
        "Connecting",
        "Pending",
        Some(vec![]),
    )
    .await
    .unwrap();

    assert!(!changed);
    assert!(queue.lock().unwrap().is_empty());
}

#[tokio::test]
async fn deleting_service_reports_pending_while_its_connector_drains() {
    let mut service = service();
    service.metadata.deletion_timestamp =
        Some(serde_json::from_value(json!("2026-01-01T00:00:00Z")).unwrap());
    let mut record = record();
    record.removing = true;
    let mut exchanges = vec![records(&record)];
    exchanges.extend(connector_termination(&record, true, true));
    exchanges.push(condition(&service, "CleanupPending", false));
    let (context, queue) = mock(exchanges);
    service_inner(&service, &context).await.unwrap();

    assert!(queue.lock().unwrap().is_empty());
}

#[tokio::test]
async fn unmanaged_service_clears_its_status_before_removing_the_finalizer() {
    let mut service = service();
    service.metadata.generation = None;
    service.spec.as_mut().unwrap().type_ = Some("ClusterIP".into());
    service.spec.as_mut().unwrap().load_balancer_class = None;
    let removed = json!({
        "conditions": [{
            "type": "TunnelLBReady", "status": "False", "reason": "Removed",
            "message": "Tunnel publication removed.",
            "lastTransitionTime": "2026-01-01T00:00:00Z",
        }],
        "loadBalancer": {},
    });
    let (context, queue) = mock(vec![
        Exchange::get(path("configmaps", ""), list("ConfigMap", vec![])),
        Exchange::inspect(
            "PATCH",
            format!("/api/v1/namespaces/{TENANT}/services/web/status"),
            200,
            |body| {
                assert_eq!(body["status"]["loadBalancer"]["ingress"], json!([]));
                assert_eq!(body["status"]["conditions"][0]["reason"], "Removed");
                assert!(
                    body["status"]["conditions"][0]
                        .get("observedGeneration")
                        .is_none()
                );

                json!(self::service())
            },
        ),
        Exchange::get(path("configmaps", ""), list("ConfigMap", vec![])),
        Exchange::inspect(
            "PATCH",
            format!("/api/v1/namespaces/{TENANT}/services/web"),
            200,
            |body| {
                assert_eq!(body["metadata"]["resourceVersion"], "12");
                assert_eq!(body["metadata"]["finalizers"], json!([]));

                json!(self::service())
            },
        ),
    ]);
    service_inner(&service, &context).await.unwrap();
    service.metadata.resource_version = Some("12".into());
    service.status = Some(serde_json::from_value(removed).unwrap());
    service_inner(&service, &context).await.unwrap();

    assert!(queue.lock().unwrap().is_empty());
}
