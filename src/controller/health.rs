use anyhow::Result;
use k8s_openapi::api::core::v1::Namespace;
use kube::{Api, Client};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{net::TcpListener, time::timeout};

use crate::http::{self, Response, Route};

pub(super) async fn serve_health(
    address: SocketAddr,
    healthy: Arc<AtomicBool>,
    client: Client,
    namespace: String,
) -> Result<()> {
    let listener = TcpListener::bind(address).await?;
    let namespaces = Api::<Namespace>::all(client);
    http::serve(listener, move |route| {
        let healthy = healthy.load(Ordering::Relaxed);
        let namespaces = namespaces.clone();
        let namespace = namespace.clone();

        async move {
            match route {
                Route::Health => Response::Healthy,
                Route::Ready => {
                    let ready = healthy
                        && timeout(Duration::from_millis(1500), namespaces.get(&namespace))
                            .await
                            .is_ok_and(|result| result.is_ok());

                    if ready {
                        Response::Healthy
                    } else {
                        Response::Unavailable
                    }
                }
                _ => Response::NotFound,
            }
        }
    })
    .await;

    Ok(())
}
