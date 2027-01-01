use super::*;
use crate::controller::assignment::Assignments;

fn connector(record: &PublicationRecord) -> Exchange {
    Exchange::get(
        path("deployments", &record.publication.id),
        json!({
            "spec": {
                "selector": {},
                "template": {"metadata": {"annotations": {
                    "tunnellb.io/config-hash": record.config_hash,
                }}},
            },
        }),
    )
}

#[tokio::test]
async fn stalled_removal_does_not_hide_revocation_on_another_edge() {
    for failing in [false, true] {
        let active = record();
        let mut retiring = record();
        retiring.removing = true;
        retiring.publication.server_uid = "old-uid".into();
        retiring.publication.server_name = "old-edge".into();
        retiring.publication.id = publication_id("service-uid", "old-uid");
        let service = service();
        let mut exchanges = vec![Exchange::get(
            path("configmaps", ""),
            list(
                "ConfigMap",
                vec![record_object(&retiring), record_object(&active)],
            ),
        )];

        if failing {
            exchanges.push(Exchange::reply(
                "GET",
                path("deployments", &retiring.publication.id),
                503,
                status(503),
            ));
        } else {
            exchanges.extend(connector_termination(&retiring, true, false));
        }

        exchanges.push(Exchange::get(
            format!("/api/v1/namespaces/{TENANT}"),
            json!({"metadata": {"name": TENANT}}),
        ));
        exchanges.extend(connector_termination(&active, true, true));
        exchanges.push(condition(&service, "InvalidService", true));
        let (context, queue) = mock(exchanges);
        service_inner(&service, &context).await.unwrap();

        assert!(queue.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn invalid_server_edits_and_pending_upgrades_preserve_approved_connectors() {
    for edit in [
        "address", "ssh-port", "ssh-user", "secret", "upgrade", "capacity",
    ] {
        let record = record();
        let mut server = assigned_server(&record);

        match edit {
            "address" => server.spec.address = "1.1.1.1".into(),
            "ssh-port" => server.spec.ssh.port = 2222,
            "ssh-user" => server.spec.ssh.user.clear(),
            "secret" => server.spec.ssh.private_key_secret_ref.name = "rotated".into(),
            "upgrade" => server.status.as_mut().unwrap().enrolled_revision = Some("old".into()),
            "capacity" => server.spec.control_port_range.end = 20000,
            _ => unreachable!(),
        }

        let service = service();
        let mut exchanges = ready_backend(&record, &service, &[server]);
        exchanges.push(connector(&record));
        exchanges.push(condition(&service, "ServerNotReady", true));
        let (context, queue) = mock(exchanges);
        service_inner(&service, &context).await.unwrap();

        assert!(queue.lock().unwrap().is_empty(), "{edit}");
    }
}

#[tokio::test]
async fn a_server_typo_cannot_override_a_namespace_revocation() {
    let record = record();
    let mut server = assigned_server(&record);
    server.spec.address = "invalid".into();
    server.spec.allowed_namespaces = vec!["other-tenant".into()];
    let service = service();
    let mut exchanges = ready_backend(&record, &service, &[server]);
    exchanges.extend(mark_removing(&record, 200));
    exchanges.extend(connector_termination(&record, true, true));
    exchanges.push(condition(&service, "Reconfiguring", false));
    let (context, queue) = mock(exchanges);
    service_inner(&service, &context).await.unwrap();

    assert!(queue.lock().unwrap().is_empty());
}

#[tokio::test]
async fn provisional_ports_excluded_by_a_policy_change_are_released() {
    let mut record = record();
    record.published = false;
    record.reserved = false;
    record.applied_hash = None;
    let mut server = assigned_server(&record);
    server.spec.reserved_ports = vec![20001];
    let mut exchanges = mark_removing(&record, 200);
    exchanges.extend(connector_termination(&record, true, true));
    let (context, queue) = mock(exchanges);
    let request = &record.publication.service;
    let mut assignments = Assignments::resume(vec![record.clone()], &context).await;

    assignments
        .reconcile(request, &[server], &[], false, &context)
        .await
        .unwrap();

    assert!(assignments.reconfiguring);
    assert!(assignments.records.is_empty());
    assert!(queue.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_corrected_ssh_port_can_repair_a_stale_record_snapshot() {
    let mut record = record();
    let approved = assigned_server(&record);
    record.server_spec.ssh.port = 2222;
    let (context, queue) = mock(vec![]);
    let mut assignments = Assignments::resume(vec![record.clone()], &context).await;

    assignments
        .reconcile(
            &record.publication.service,
            &[approved],
            &[],
            false,
            &context,
        )
        .await
        .unwrap();

    assert!(assignments.paused.is_empty());
    assert_eq!(assignments.records.len(), 1);
    assert!(!assignments.reconfiguring);
    assert!(queue.lock().unwrap().is_empty());
}

#[tokio::test]
async fn unavailable_backends_do_not_hide_failures_to_check_or_stop_the_connector() {
    for duplicate in [false, true] {
        let record = record();
        let server = assigned_server(&record);
        let mut servers = vec![server.clone()];

        if duplicate {
            let mut other = server;
            other.metadata.name = Some("other".into());
            other.metadata.uid = Some("another-uid".into());
            servers.push(other);
        }

        let mut exchanges = unavailable_backend(&record, &servers);
        exchanges.push(Exchange::reply(
            "GET",
            path("deployments", &record.publication.id),
            503,
            status(503),
        ));
        let (context, queue) = mock(exchanges);
        let error = service_inner(&service(), &context).await.unwrap_err();

        assert!(error.is::<kube::Error>());
        assert!(queue.lock().unwrap().is_empty());
    }
}
