//! TCP accept helper applying low-latency socket options.

use std::io;
use std::net::SocketAddr;

use tokio::net::{TcpListener, TcpStream};

/// Accepts one TCP connection and enables `TCP_NODELAY` before serving it.
///
/// Disabling Nagle avoids delaying small HTTP responses behind unacknowledged
/// writes on persistent connections. The socket option is best effort: a
/// failed option call leaves the accepted stream usable without the flag.
///
/// # Errors
/// Returns the listener's I/O error when no connection can be accepted.
pub(crate) async fn accept_tcp(listener: &TcpListener) -> io::Result<(TcpStream, SocketAddr)> {
    let (stream, peer) = listener.accept().await?;
    let _ = stream.set_nodelay(true);
    Ok((stream, peer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn accepted_stream_has_nodelay_enabled() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ephemeral");
        let addr = listener.local_addr().expect("local addr");
        let client = tokio::spawn(async move { TcpStream::connect(addr).await.expect("connect") });
        let (server, _peer) = accept_tcp(&listener).await.expect("accept");
        assert!(server.nodelay().expect("nodelay query"), "accepted socket must enable TCP_NODELAY");
        let _client = client.await.expect("client task");
    }
}
