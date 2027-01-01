use super::*;
use crate::controller::publication::allocation_server;
use crate::{allocation::Ledger, controller::reservation::commit_reservation};

fn ledger_object(record: &PublicationRecord, control: u16) -> Value {
    let server = assigned_server(record);
    let publication = &record.publication;
    let mut ledger = Ledger::default();
    ledger
        .allocate(&publication.id, &publication.service, &server)
        .unwrap();
    ledger
        .allocations
        .get_mut(&publication.id)
        .unwrap()
        .control_port = control;
    let name = format!(
        "ports-{}",
        &hex::encode(Sha256::digest(publication.server_uid.as_bytes()))[..20]
    );

    json!({
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {
            "name": name, "namespace": OPERATOR, "uid": "ledger-uid", "resourceVersion": "3",
            "labels": {
                MANAGED_LABEL: "tunnellb", "tunnellb.io/kind": "allocation",
                "tunnellb.io/server-uid": publication.server_uid,
            },
        },
        "data": {"ledger.json": serde_json::to_string(&ledger).unwrap()},
    })
}

#[tokio::test]
async fn remote_control_commit_recovers_after_record_write_failure_before_any_apply() {
    let (context, _) = mock(vec![]);
    let mut provisional = record();
    provisional.published = false;
    provisional.applied_hash = None;
    provisional.reserved = false;
    provisional.config_hash =
        publication_hash(&provisional.publication, &context.resources).unwrap();
    let server = assigned_server(&provisional);
    let selected = provisional.publication.control_port + 1;
    let ledger = ledger_object(&provisional, provisional.publication.control_port);
    let confirmed = ledger_object(&provisional, selected);
    let ledger_path = path("configmaps", ledger["metadata"]["name"].as_str().unwrap());
    let mut committed = provisional.clone();
    committed.publication.control_port = selected;
    committed.config_hash = publication_hash(&committed.publication, &context.resources).unwrap();
    committed.reserved = true;
    let expected_ledger = confirmed.clone();
    let mut exchanges = vec![
        Exchange::get(ledger_path.clone(), ledger),
        Exchange::inspect("PUT", ledger_path.clone(), 200, move |body| {
            assert_eq!(body, expected_ledger);
            body
        }),
    ];
    exchanges.extend(save_record(&provisional, &committed, 503));

    // Restart with only the ledger write persisted. Recovery must save the
    // selected port, then repeat Reserve; it cannot infer permission to Apply.
    exchanges.push(Exchange::reply(
        "GET",
        path("deployments", &provisional.publication.id),
        404,
        status(404),
    ));
    exchanges.extend(connector_termination(&provisional, false, false));
    exchanges.push(Exchange::get(ledger_path.clone(), confirmed.clone()));
    let mut recovered = committed.clone();
    recovered.reserved = false;
    exchanges.extend(save_record(&provisional, &recovered, 200));

    // Repeating the successful remote answer needs no second ledger mutation.
    exchanges.push(Exchange::get(ledger_path, confirmed));
    exchanges.extend(save_record(&recovered, &committed, 200));
    let (context, queue) = mock(exchanges);
    assert!(
        commit_reservation(&mut provisional.clone(), &server, selected, &context)
            .await
            .is_err()
    );
    assert!(
        !ensure_publication(
            &mut provisional,
            &server,
            crate::jobs::Checks::Once,
            &context
        )
        .await
        .unwrap()
    );
    assert!(!provisional.reserved);
    assert_eq!(provisional.publication.control_port, selected);
    commit_reservation(&mut provisional, &server, selected, &context)
        .await
        .unwrap();
    assert!(provisional.reserved);
    assert_eq!(provisional.config_hash, committed.config_hash);
    assert!(queue.lock().unwrap().is_empty());
}

#[tokio::test]
async fn remote_answer_cannot_move_an_applied_publication_control_port() {
    let mut record = record();
    let server = assigned_server(&record);
    let selected = record.publication.control_port + 1;
    let (context, queue) = mock(vec![]);
    assert!(
        commit_reservation(&mut record, &server, selected, &context)
            .await
            .is_err()
    );
    assert!(queue.lock().unwrap().is_empty());
}

#[test]
fn restored_leases_use_the_granted_pair_even_if_current_policy_would_exclude_it() {
    for metrics in [false, true] {
        let mut record = record();
        record.publication.frp_metrics = metrics;
        let mut server = assigned_server(&record);
        server.spec.control_port_range = PortRange {
            start: 29000,
            end: 29001,
        };
        server.spec.reserved_ports = vec![443, 20000, 20001, 8443];
        let mut ledger = crate::allocation::Ledger::default();
        let restored = ledger
            .restore(&allocation_server(&record, &server), &record.publication)
            .unwrap();

        assert_eq!(restored, 20000);
        let mut other = record.publication.service.clone();
        other.uid = "second".into();
        other.ports[0].port = 8443;
        assert!(ledger.allocate("new", &other, &server).is_err());
        other.ports[0].port = 80;
        assert_eq!(ledger.allocate("new", &other, &server).unwrap(), 29000);
    }
}

#[tokio::test]
async fn orphan_sweep_releases_pre_record_allocations_even_for_live_services() {
    let record = record();
    let service = service();
    let server = assigned_server(&record);
    let ledger = ledger_object(&record, record.publication.control_port);
    let name = ledger["metadata"]["name"].as_str().unwrap();
    let url = path("configmaps", name);
    let (context, queue) = mock(vec![
        Exchange::get(
            "/api/v1/services".into(),
            list("Service", vec![json!(service)]),
        ),
        Exchange::get(
            "/apis/tunnellb.io/v1alpha1/servers".into(),
            list("Server", vec![json!(server)]),
        ),
        Exchange::get(path("configmaps", ""), list("ConfigMap", vec![])),
        Exchange::get(path("pods", ""), list("Pod", vec![])),
        Exchange::get(url.clone(), ledger),
        Exchange::inspect("PUT", url, 200, |body| {
            let saved: Ledger =
                serde_json::from_str(body["data"]["ledger.json"].as_str().unwrap()).unwrap();

            assert!(saved.is_empty());
            assert_eq!(body["metadata"]["resourceVersion"], "3");

            body
        }),
    ]);
    crate::controller::sweep_once(&context).await.unwrap();

    assert!(queue.lock().unwrap().is_empty());
}

#[test]
fn remote_conflicts_only_defer_automatic_placement_of_the_conflicting_numbers() {
    use crate::controller::reservation::{RecentConflicts, ReservationConflict};

    let conflicts = RecentConflicts::default();
    let record = record();
    let mut server = assigned_server(&record);
    let publication = &record.publication;
    let mut service = publication.service.clone();
    conflicts.remember(publication, &server, ReservationConflict::Port(443));

    assert_eq!(
        conflicts.active(&publication.id, &server, &service),
        Some(ReservationConflict::Port(443)),
    );
    service.servers = vec!["edge".into()];
    assert_eq!(conflicts.active(&publication.id, &server, &service), None);
    service.servers.clear();
    service.ports[0].port = 8443;
    assert_eq!(conflicts.active(&publication.id, &server, &service), None);

    conflicts.remember(publication, &server, ReservationConflict::ControlRange);

    assert_eq!(
        conflicts.active(&publication.id, &server, &service),
        Some(ReservationConflict::ControlRange),
    );
    server.metadata.generation = Some(2);
    assert_eq!(conflicts.active(&publication.id, &server, &service), None);
    conflicts.remember(publication, &server, ReservationConflict::ControlRange);
    server.spec.control_port_range.end += 1;
    assert_eq!(conflicts.active(&publication.id, &server, &service), None);
}

#[tokio::test]
async fn fallback_skips_the_rejected_host_but_respects_explicit_placement() {
    use crate::controller::reservation::ReservationConflict;

    for explicit in [false, true] {
        let record = record();
        let mut service = service();
        let first = assigned_server(&record);
        let mut second = first.clone();
        second.metadata.name = Some("z-fallback".into());
        second.metadata.uid = Some("alternate".into());
        second.spec.address = "1.1.1.1".into();
        second.status.as_mut().unwrap().enrolled_revision =
            Some(crate::controller::server::enrollment_revision(&second, "tunnellb:test").unwrap());

        if explicit {
            service.metadata.annotations = Some(BTreeMap::from([(
                "tunnellb.io/servers".into(),
                "edge".into(),
            )]));
        }

        let target = if explicit { "server-uid" } else { "alternate" };
        let id = publication_id("service-uid", target);
        let mut exchanges = ready_backend(&record, &service, &[first.clone(), second]);
        exchanges[0] = Exchange::get(path("configmaps", ""), list("ConfigMap", vec![]));
        exchanges.extend([
            Exchange::reply("GET", path("configmaps", &id), 404, status(404)),
            Exchange::reply(
                "GET",
                path(
                    "configmaps",
                    &format!(
                        "ports-{}",
                        &hex::encode(Sha256::digest(target.as_bytes()))[..20],
                    ),
                ),
                404,
                status(404),
            ),
            Exchange::inspect("POST", path("configmaps", ""), 503, move |body| {
                let ledger: Ledger =
                    serde_json::from_str(body["data"]["ledger.json"].as_str().unwrap()).unwrap();
                assert_eq!(ledger.allocations[&id].server_uid, target);

                status(503)
            }),
        ]);
        let (context, queue) = mock(exchanges);
        context
            .conflicts
            .remember(&record.publication, &first, ReservationConflict::Port(443));

        let error = service_inner(&service, &context).await.unwrap_err();
        assert!(error.is::<kube::Error>());
        assert!(queue.lock().unwrap().is_empty());
    }
}
