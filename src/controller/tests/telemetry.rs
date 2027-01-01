use super::*;
use k8s_openapi::api::core::v1::Pod;

fn pod(uid: &str, phase: &str, restarts: i32) -> Pod {
    serde_json::from_value(json!({
        "metadata": {
            "uid": uid,
            "labels": {PUBLICATION_LABEL: "test-restart-gauge"},
        },
        "status": {
            "phase": phase,
            "containerStatuses": [{
                "name": "connector",
                "image": "tunnellb:test",
                "imageID": "",
                "ready": true,
                "restartCount": restarts,
            }],
        },
    }))
    .unwrap()
}

#[test]
fn restart_gauge_follows_the_latest_live_connector_independent_of_list_order() {
    let mut previous = pod("z", "Running", 101);
    previous.metadata.creation_timestamp =
        Some(serde_json::from_value(json!("2026-01-01T10:00:00Z")).unwrap());
    let mut current = pod("a", "Running", 2);
    current.metadata.creation_timestamp =
        Some(serde_json::from_value(json!("2026-01-01T10:01:00Z")).unwrap());
    let mut terminating = pod("terminating", "Running", 12);
    terminating.metadata.deletion_timestamp =
        Some(serde_json::from_value(json!("2026-01-01T10:02:00Z")).unwrap());
    terminating.metadata.creation_timestamp = terminating.metadata.deletion_timestamp.clone();
    let mut gone = pod("gone", "Failed", 40);
    gone.metadata.creation_timestamp = terminating.metadata.creation_timestamp.clone();
    let mut pods = [previous, current, terminating, gone];

    for _ in 0..2 {
        let mut snapshot = crate::metrics::Snapshot::default();
        super::super::observe_restarts(&mut snapshot, &pods);
        snapshot.publish();

        assert!(crate::metrics::render().lines().any(|line| {
            line == r#"tunnellb_connector_subprocess_restarts{publication="test-restart-gauge"} 2"#
        }));
        pods.reverse();
    }
}

#[tokio::test]
async fn connector_hash_tracks_the_metrics_listener_address_and_port() {
    let (context, _) = mock(vec![]);
    let mut options = context.resources.clone();
    let publication = record().publication;
    let original = publication_hash(&publication, &options).unwrap();

    for endpoint in ["127.0.0.1:9090", "0.0.0.0:9191"] {
        options.metrics_address = endpoint.parse().unwrap();

        assert_ne!(original, publication_hash(&publication, &options).unwrap());
    }
}
