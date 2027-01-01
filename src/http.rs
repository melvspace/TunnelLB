use std::{io, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::{sleep, timeout},
};

const MAX_HEADER: usize = 4096;
const MAX_CONNECTIONS: usize = 16;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(3);

pub(crate) enum Route {
    Health,
    Ready,
    Metrics,
    Unknown,
}

pub(crate) enum Response {
    Healthy,
    Unavailable,
    Metrics(String),
    NotFound,
}

impl Response {
    async fn write(self, socket: &mut TcpStream) -> io::Result<()> {
        let (status, content_type, body) = match &self {
            Self::Healthy => ("200 OK", "text/plain", "ok\n"),
            Self::Unavailable => ("503 Service Unavailable", "text/plain", ""),
            Self::Metrics(body) => (
                "200 OK",
                "text/plain; version=0.0.4; charset=utf-8",
                body.as_str(),
            ),
            Self::NotFound => ("404 Not Found", "text/plain", ""),
        };
        let headers = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len(),
        );
        socket.write_all(headers.as_bytes()).await?;

        socket.write_all(body.as_bytes()).await
    }
}

async fn read_route(socket: &mut TcpStream) -> io::Result<Route> {
    let mut buffer = [0; MAX_HEADER];
    let mut size = 0;

    while size < buffer.len() {
        let read = socket.read(&mut buffer[size..]).await?;

        if read == 0 {
            break;
        }

        let start = size.saturating_sub(3);
        size += read;

        if buffer[start..size]
            .windows(4)
            .any(|bytes| bytes == b"\r\n\r\n")
        {
            let line = buffer[..size]
                .split(|byte| *byte == b'\n')
                .next()
                .unwrap_or_default();

            return Ok(match line {
                b"GET /healthz HTTP/1.0\r" | b"GET /healthz HTTP/1.1\r" => Route::Health,
                b"GET /readyz HTTP/1.0\r" | b"GET /readyz HTTP/1.1\r" => Route::Ready,
                b"GET /metrics HTTP/1.0\r" | b"GET /metrics HTTP/1.1\r" => Route::Metrics,
                _ => Route::Unknown,
            });
        }
    }

    Ok(Route::Unknown)
}

/// One request per connection. Slow or aborted probes cannot stop the
/// controller or its forwarding subprocess.
pub(crate) async fn serve<F, R>(listener: TcpListener, handle: F)
where
    F: Fn(Route) -> R + Clone + Send + 'static,
    R: Future<Output = Response> + Send + 'static,
{
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));

    loop {
        let (mut socket, _) = match listener.accept().await {
            Ok(connection) => connection,
            Err(error) => {
                tracing::warn!(kind = ?error.kind(), "HTTP accept failed, retrying");
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            continue;
        };
        let handle = handle.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let request = async move {
                let route = read_route(&mut socket).await?;

                handle(route).await.write(&mut socket).await
            };
            let _ = timeout(REQUEST_TIMEOUT, request).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    async fn start() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(serve(listener, |route| async move {
            match route {
                Route::Health => Response::Healthy,
                Route::Ready => Response::Unavailable,
                _ => Response::NotFound,
            }
        }));

        (address, server)
    }

    #[tokio::test]
    async fn health_checks_wait_for_a_complete_request_and_match_exact_routes() {
        let (address, server) = start().await;

        for (request, status) in [
            ("GET /healthz HTTP/1.1", "200 OK"),
            ("GET /readyz HTTP/1.0", "503 Service Unavailable"),
            ("GET /healthz?query HTTP/1.1", "404 Not Found"),
            ("POST /readyz HTTP/1.1", "404 Not Found"),
            ("GET /metrics HTTP/1.1", "404 Not Found"),
        ] {
            let mut socket = TcpStream::connect(address).await.unwrap();
            socket
                .write_all(format!("{request}\r\nHost: local\r\n\r").as_bytes())
                .await
                .unwrap();
            let mut byte = [0];
            assert!(
                timeout(Duration::from_millis(20), socket.read(&mut byte))
                    .await
                    .is_err(),
            );
            socket.write_all(b"\n").await.unwrap();
            let mut response = String::new();
            socket.read_to_string(&mut response).await.unwrap();

            assert!(response.starts_with(&format!("HTTP/1.1 {status}\r\n")));
        }

        server.abort();
    }

    #[tokio::test]
    async fn stalled_clients_time_out_without_blocking_healthy_probes() {
        let (address, server) = start().await;
        let mut stalled = TcpStream::connect(address).await.unwrap();
        stalled.write_all(b"GET /healthz").await.unwrap();
        let mut healthy = TcpStream::connect(address).await.unwrap();
        healthy
            .write_all(b"GET /healthz HTTP/1.0\r\n\r\n")
            .await
            .unwrap();
        let mut response = String::new();
        timeout(
            Duration::from_secs(1),
            healthy.read_to_string(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK"));
        let mut byte = [0];
        let count = timeout(
            REQUEST_TIMEOUT + Duration::from_secs(1),
            stalled.read(&mut byte),
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(count, 0);
        server.abort();
    }
}
