//! TCP accept helper applying low-latency socket options and transient-error retries.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};

/// Short pause before retrying an accept error that is not a peer connection error.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

fn is_connection_error(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
    )
}

/// Accepts until one connection succeeds, retrying errors instead of failing the listener.
///
/// Peer connection errors retry immediately; any other accept error waits
/// `backoff` before retrying so a persistent failure cannot spin the loop.
async fn accept_loop<F, Fut>(mut accept: F, backoff: Duration) -> (TcpStream, SocketAddr)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = io::Result<(TcpStream, SocketAddr)>>,
{
    loop {
        match accept().await {
            Ok(accepted) => return accepted,
            Err(error) if is_connection_error(error.kind()) => {}
            Err(_error) => tokio::time::sleep(backoff).await,
        }
    }
}

/// Accepts one TCP connection, retrying errors and enabling `TCP_NODELAY`.
///
/// Disabling Nagle avoids delaying small HTTP responses behind unacknowledged
/// writes on persistent connections. The socket option is best effort: a
/// failed option call leaves the accepted stream usable without the flag.
pub(crate) async fn accept_tcp(listener: &TcpListener) -> (TcpStream, SocketAddr) {
    accept_loop(
        || async {
            let (stream, peer) = listener.accept().await?;
            let _ = stream.set_nodelay(true);
            Ok((stream, peer))
        },
        ACCEPT_BACKOFF,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn accepted_stream_has_nodelay_enabled() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ephemeral");
        let addr = listener.local_addr().expect("local addr");
        let client = tokio::spawn(async move { TcpStream::connect(addr).await.expect("connect") });
        let (server, _peer) = accept_tcp(&listener).await;
        assert!(server.nodelay().expect("nodelay query"), "accepted socket must enable TCP_NODELAY");
        let _client = client.await.expect("client task");
    }

    #[tokio::test]
    async fn accept_retries_connection_and_resource_errors_until_success() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ephemeral");
        let addr = listener.local_addr().expect("local addr");
        let client = tokio::spawn(async move { TcpStream::connect(addr).await.expect("connect") });
        let mut attempts = 0_u32;
        let listener_ref = &listener;
        let (server, _peer) = accept_loop(
            || {
                attempts += 1;
                let attempt = attempts;
                async move {
                    if attempt == 1 {
                        return Err(io::Error::new(io::ErrorKind::ConnectionReset, "peer reset"));
                    }
                    if attempt == 2 {
                        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "resource pressure"));
                    }
                    let (stream, peer) = listener_ref.accept().await?;
                    let _ = stream.set_nodelay(true);
                    Ok((stream, peer))
                }
            },
            Duration::ZERO,
        )
        .await;
        assert_eq!(attempts, 3, "both error classes retry until a connection is accepted");
        assert!(server.nodelay().expect("nodelay query"), "accepted socket keeps TCP_NODELAY");
        let _client = client.await.expect("client task");
    }

    #[test]
    fn connection_errors_are_classified_distinctly() {
        for kind in [
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::ConnectionRefused,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::Interrupted,
        ] {
            assert!(is_connection_error(kind), "connection error kind {kind:?} retries immediately");
        }
        for kind in [io::ErrorKind::PermissionDenied, io::ErrorKind::OutOfMemory, io::ErrorKind::Other] {
            assert!(!is_connection_error(kind), "resource error kind {kind:?} backs off");
        }
    }

    #[tokio::test]
    async fn connection_error_retries_without_waiting_for_the_backoff() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ephemeral");
        let addr = listener.local_addr().expect("local addr");
        let client = tokio::spawn(async move { TcpStream::connect(addr).await.expect("connect") });
        let listener_ref = &listener;
        let mut attempts = 0_u32;
        let backoff = Duration::from_secs(3_600);
        let accepted = tokio::time::timeout(
            Duration::from_secs(1),
            accept_loop(
                || {
                    attempts += 1;
                    let attempt = attempts;
                    async move {
                        if attempt == 1 {
                            return Err(io::Error::new(io::ErrorKind::ConnectionReset, "peer reset"));
                        }
                        listener_ref.accept().await
                    }
                },
                backoff,
            ),
        )
        .await;
        assert!(accepted.is_ok(), "connection errors must retry immediately, not sleep the backoff");
        let _client = client.await.expect("client task");
    }
}
