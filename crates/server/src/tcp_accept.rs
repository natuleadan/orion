//! TCP accept helper applying low-latency socket options and transient-error retries.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};

/// Runtime pause switch for an accept loop, shared across clones.
///
/// Pausing stops the loop from accepting new sockets without discarding the
/// kernel backlog; resuming lets pending peers connect again.
#[derive(Debug, Clone)]
pub struct AcceptControl {
    paused: std::sync::Arc<AtomicBool>,
    notify: std::sync::Arc<tokio::sync::Notify>,
}

impl Default for AcceptControl {
    fn default() -> Self {
        Self::new()
    }
}

impl AcceptControl {
    /// Creates an unpaused control handle.
    #[must_use]
    pub fn new() -> Self {
        Self {
            paused: std::sync::Arc::new(AtomicBool::new(false)),
            notify: std::sync::Arc::new(tokio::sync::Notify::new()),
        }
    }

    /// Pauses acceptance; in-flight accepts already woken still complete.
    pub fn pause(&self) {
        self.paused.store(true, Ordering::Release);
    }

    /// Resumes acceptance and wakes any loop waiting for it.
    pub fn resume(&self) {
        self.paused.store(false, Ordering::Release);
        self.notify.notify_waiters();
    }

    /// Returns whether acceptance is currently paused.
    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Acquire)
    }

    /// Waits until acceptance is enabled, returning immediately when unpaused.
    pub async fn wait_until_resumed(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            let _ = notified.as_mut().enable();
            if !self.is_paused() {
                return;
            }
            notified.await;
        }
    }
}

/// Optional per-socket options applied to every accepted connection.
///
/// Linger is `None` by default (kernel default close behavior); a zero
/// linger requests an abortive close. TCP keep-alive idle/interval are
/// applied best-effort only with the `socket-keepalive` feature; without it
/// they are recorded but not applied, so no socket option is forced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TcpNodelay {
    /// Enable `TCP_NODELAY` (default).
    Enabled,
    /// Leave Nagle enabled.
    Disabled,
}

/// Optional per-socket options applied to every accepted connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpAcceptOptions {
    /// Idle time before TCP keep-alive probes start, or zero to disable.
    pub keepalive_idle: Duration,
    /// Interval between TCP keep-alive probes once started, or zero for default.
    pub keepalive_interval: Duration,
    /// Retries before a dead keep-alive peer is declared gone, or zero for default.
    pub keepalive_retries: u32,
    /// Linger duration on close, or `None` to leave the default.
    pub linger: Option<Duration>,
    /// `TCP_NODELAY` policy applied on accept (enabled by default).
    pub nodelay: TcpNodelay,
}

impl Default for TcpAcceptOptions {
    fn default() -> Self {
        Self {
            keepalive_idle: Duration::ZERO,
            keepalive_interval: Duration::ZERO,
            keepalive_retries: 0,
            linger: None,
            nodelay: TcpNodelay::Enabled,
        }
    }
}

impl TcpAcceptOptions {
    /// Sets the `TCP_NODELAY` policy for accepted sockets.
    #[must_use]
    pub const fn with_nodelay(mut self, nodelay: TcpNodelay) -> Self {
        self.nodelay = nodelay;
        self
    }

    fn apply(&self, stream: &TcpStream) {
        let _ = stream.set_nodelay(matches!(self.nodelay, TcpNodelay::Enabled));
        #[expect(deprecated, reason = "linger is an explicit opt-in to abortive or bounded close")]
        {
            let _ = stream.set_linger(self.linger);
        }
        #[cfg(feature = "socket-keepalive")]
        apply_keepalive(stream, *self);
    }
}

#[cfg(feature = "socket-keepalive")]
fn apply_keepalive(stream: &TcpStream, options: TcpAcceptOptions) {
    if options.keepalive_idle.is_zero() {
        return;
    }
    let mut keepalive = socket2::TcpKeepalive::new().with_time(options.keepalive_idle);
    if !options.keepalive_interval.is_zero() {
        keepalive = keepalive.with_interval(options.keepalive_interval);
    }
    if options.keepalive_retries > 0 {
        keepalive = keepalive.with_retries(options.keepalive_retries);
    }
    let socket_ref = socket2::SockRef::from(stream);
    let _ = socket_ref.set_tcp_keepalive(&keepalive);
}

#[cfg(all(test, feature = "socket-keepalive", unix))]
fn keepalive_status(stream: &TcpStream) -> Option<(Duration, Duration, bool)> {
    let socket_ref = socket2::SockRef::from(stream);
    let enabled = socket_ref.keepalive().ok()?;
    let time = socket_ref.tcp_keepalive_time().ok()?;
    let interval = socket_ref.tcp_keepalive_interval().ok()?;
    Some((time, interval, enabled))
}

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
async fn accept_loop<F, Fut>(mut accept: F, backoff: Duration, control: Option<&AcceptControl>) -> (TcpStream, SocketAddr)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = io::Result<(TcpStream, SocketAddr)>>,
{
    loop {
        if let Some(control) = control {
            control.wait_until_resumed().await;
        }
        match accept().await {
            Ok(accepted) => {
                if let Some(control) = control {
                    control.wait_until_resumed().await;
                }
                return accepted;
            }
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
#[cfg(test)]
pub(crate) async fn accept_tcp(listener: &TcpListener) -> (TcpStream, SocketAddr) {
    accept_tcp_with_options(listener, TcpAcceptOptions::default(), None).await
}

/// Accepts one TCP connection applying `options` and honoring an optional pause control.
pub(crate) async fn accept_tcp_with_options(
    listener: &TcpListener,
    options: TcpAcceptOptions,
    control: Option<&AcceptControl>,
) -> (TcpStream, SocketAddr) {
    accept_loop(
        || async {
            let (stream, peer) = listener.accept().await?;
            options.apply(&stream);
            Ok((stream, peer))
        },
        ACCEPT_BACKOFF,
        control,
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
            None,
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
                None,
            ),
        )
        .await;
        assert!(accepted.is_ok(), "connection errors must retry immediately, not sleep the backoff");
        let _client = client.await.expect("client task");
    }

    #[tokio::test]
    async fn accept_control_pauses_and_resumes_without_losing_pending_peer() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ephemeral");
        let addr = listener.local_addr().expect("local addr");
        let control = AcceptControl::new();
        control.pause();
        assert!(control.is_paused(), "pause is observable");
        let client = tokio::spawn(async move { TcpStream::connect(addr).await.expect("connect") });
        let accepted = tokio::time::timeout(Duration::from_millis(120), accept_tcp_with_options(&listener, TcpAcceptOptions::default(), Some(&control))).await;
        assert!(accepted.is_err(), "paused accept loop must not complete while paused");
        control.resume();
        let (server, _peer) = tokio::time::timeout(Duration::from_secs(2), accept_tcp_with_options(&listener, TcpAcceptOptions::default(), Some(&control)))
            .await
            .expect("resume makes the pending peer acceptable");
        assert!(server.nodelay().expect("nodelay query"), "resumed socket keeps TCP_NODELAY");
        let _client = client.await.expect("client task");
    }

    #[tokio::test]
    async fn accept_tcp_with_options_applies_linger_and_default_keeps_socket_defaults() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ephemeral");
        let addr = listener.local_addr().expect("local addr");
        let client = tokio::spawn(async move { TcpStream::connect(addr).await.expect("connect") });
        let options = TcpAcceptOptions { keepalive_idle: Duration::ZERO, keepalive_interval: Duration::ZERO, keepalive_retries: 0, linger: Some(Duration::ZERO), ..TcpAcceptOptions::default() };
        let (server, _peer) = accept_tcp_with_options(&listener, options, None).await;
        assert!(server.nodelay().expect("nodelay query"), "nodelay stays enabled");
        assert_eq!(server.linger().expect("linger query"), Some(Duration::ZERO), "zero linger is applied");
        let _client = client.await.expect("client task");
        let second = tokio::spawn(async move { TcpStream::connect(addr).await.expect("connect") });
        let (default_socket, _peer) = accept_tcp_with_options(&listener, TcpAcceptOptions::default(), None).await;
        assert_eq!(default_socket.linger().expect("default linger query"), None, "default options leave linger unset");
        let _second = second.await.expect("second client task");
    }
    #[tokio::test]
    async fn accept_tcp_with_options_honors_nodelay_disabled() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client = tokio::spawn(async move { TcpStream::connect(addr).await.expect("connect") });
        let options = TcpAcceptOptions::default().with_nodelay(TcpNodelay::Disabled);
        let (server, _peer) = accept_tcp_with_options(&listener, options, None).await;
        assert!(!server.nodelay().expect("nodelay query"), "disabled nodelay is applied");
        let _client = client.await.expect("client task");
    }

    #[cfg(all(feature = "socket-keepalive", unix))]
    #[tokio::test]
    async fn accept_tcp_with_options_applies_keepalive_when_configured() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ephemeral");
        let addr = listener.local_addr().expect("local addr");
        let client = tokio::spawn(async move { TcpStream::connect(addr).await.expect("connect") });
        let options = TcpAcceptOptions {
            keepalive_idle: Duration::from_secs(7),
            keepalive_interval: Duration::from_secs(3),
            keepalive_retries: 4,
            linger: None,
            ..TcpAcceptOptions::default()
        };
        let (server, _peer) = accept_tcp_with_options(&listener, options, None).await;
        let (time, interval, enabled) = keepalive_status(&server).expect("keepalive status readable");
        assert!(enabled, "keepalive enabled on the accepted socket");
        assert_eq!(time, Duration::from_secs(7), "idle time applied");
        assert_eq!(interval, Duration::from_secs(3), "probe interval applied");
        let _client = client.await.expect("client task");
    }

}
