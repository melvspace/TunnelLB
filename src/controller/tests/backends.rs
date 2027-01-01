use super::*;
use crate::controller::backends::verified_backends;

#[tokio::test]
async fn stale_pod_identity_is_confirmed_once_against_both_fresh_lists() {
    for problem in ["missing", "uid", "read-error"] {
        let record = record();
        let service = service();
        let request = &record.publication.service;
        let snapshot = || {
            ready_backend(&record, &service, &[])
                .into_iter()
                .skip(2)
                .take(2)
        };
        let mut exchanges = snapshot().collect::<Vec<_>>();
        let pods = &mut exchanges[1];
        let original = std::mem::replace(&mut pods.respond, Box::new(|_| Value::Null));
        pods.respond = Box::new(move |body| {
            let mut list = original(body);

            if problem == "uid" {
                list["items"][0]["metadata"]["uid"] = json!("recreated");
            } else {
                list["items"] = json!([]);
            }

            list
        });

        if problem == "read-error" {
            exchanges.push(Exchange::reply(
                "GET",
                format!("/apis/discovery.k8s.io/v1/namespaces/{TENANT}/endpointslices"),
                503,
                status(503),
            ));
        } else {
            exchanges.extend(snapshot());
        }

        let (context, queue) = mock(exchanges);
        let result = verified_backends(&service, request, &context).await;

        if problem == "read-error" {
            assert!(
                result
                    .unwrap_err()
                    .is::<crate::validation::StalePodReference>()
            );
        } else {
            assert_eq!(result.unwrap(), record.backend_ports);
        }

        assert!(queue.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn initial_api_errors_are_distinct_from_unverified_endpoints() {
    let (context, queue) = mock(vec![Exchange::reply(
        "GET",
        format!("/apis/discovery.k8s.io/v1/namespaces/{TENANT}/endpointslices"),
        503,
        status(503),
    )]);
    let record = record();
    let result = verified_backends(&service(), &record.publication.service, &context).await;

    assert!(result.unwrap_err().is::<kube::Error>());
    assert!(queue.lock().unwrap().is_empty());
}
