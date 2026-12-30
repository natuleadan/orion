//! Lifecycle hooks and structured error handler types for [`crate::wss_gateway::WssGateway`].

use std::sync::Arc;

use orion_transport_wss::{WssError, WssFrame};

/// Reason why a live WebSocket session terminated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WssDisconnectReason {
    /// Clean RFC 6455 close handshake (`1000`).
    Normal,
    /// Peer closed the underlying transport without a close frame.
    PeerClosed,
    /// Per-session message or byte quota was exceeded (`1008`).
    QuotaExceeded,
    /// RFC 6455 framing or UTF-8 protocol violation (`1002`/`1007`/`1009`).
    ProtocolError,
    /// Outbound frame write or flush exceeded the configured write timeout.
    WriteTimeout,
    /// Partial inbound frame did not complete before the incomplete-frame deadline.
    IncompleteFrameTimeout,
    /// Async message dispatcher queue overflowed.
    Overloaded,
    /// Server shutdown or cancellation token fired (`1001`).
    ServerShutdown,
    /// Underlying socket I/O error.
    IoError,
}

/// Structured session error surfaced to [`WsErrorHandler`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum WssSessionError {
    /// Frame decoder rejected the inbound bytes.
    Decode(WssError),
    /// Per-session quota rejected the inbound frame.
    QuotaExceeded,
    /// Inbound synchronous message callback panicked.
    HandlerPanic,
    /// Outbound write/flush exceeded `write_timeout_ms`.
    WriteTimeout,
    /// Partial inbound frame exceeded `incomplete_frame_timeout_ms`.
    IncompleteFrameTimeout,
    /// Async message dispatcher queue overflowed.
    Overloaded,
    /// Underlying transport I/O error.
    Io,
}

impl core::fmt::Display for WssSessionError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Decode(error) => write!(formatter, "websocket frame decode failed: {error}"),
            Self::QuotaExceeded => formatter.write_str("websocket session quota exceeded"),
            Self::HandlerPanic => formatter.write_str("websocket message handler panicked"),
            Self::WriteTimeout => formatter.write_str("websocket write timed out"),
            Self::IncompleteFrameTimeout => {
                formatter.write_str("websocket incomplete frame timed out")
            }
            Self::Overloaded => formatter.write_str("websocket session overloaded"),
            Self::Io => formatter.write_str("websocket transport i/o error"),
        }
    }
}

impl std::error::Error for WssSessionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Decode(error) => Some(error),
            Self::QuotaExceeded
            | Self::HandlerPanic
            | Self::WriteTimeout
            | Self::IncompleteFrameTimeout
            | Self::Overloaded
            | Self::Io => None,
        }
    }
}

/// Callback invoked once when a live WebSocket session registers on the gateway.
pub type WssConnectHandler = Arc<dyn Fn(&str) + Send + Sync>;

/// Callback invoked exactly once when a live WebSocket session terminates.
pub type WssDisconnectHandler = Arc<dyn Fn(&str, WssDisconnectReason) + Send + Sync>;

/// Optional structured error handler that may return an override RFC 6455 reply/close frame.
pub type WsErrorHandler =
    Arc<dyn Fn(&str, &WssSessionError) -> Option<WssFrame> + Send + Sync>;

/// Invokes a connect hook inside `catch_unwind` so a panicking callback cannot abort setup.
pub(crate) fn invoke_on_connect(handler: Option<&WssConnectHandler>, client_id: &str) {
    if let Some(cb) = handler {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cb(client_id)));
    }
}

/// Invokes a disconnect hook inside `catch_unwind` so a panicking callback cannot abort cleanup.
pub(crate) fn invoke_on_disconnect(
    handler: Option<&WssDisconnectHandler>,
    client_id: &str,
    reason: WssDisconnectReason,
) {
    if let Some(cb) = handler {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cb(client_id, reason)));
    }
}

/// Invokes a structured error handler inside `catch_unwind`, returning any override frame.
pub(crate) fn invoke_error_handler(
    handler: Option<&WsErrorHandler>,
    client_id: &str,
    err: &WssSessionError,
) -> Option<WssFrame> {
    let cb = handler?;
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cb(client_id, err)))
        .ok()
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::{WssDisconnectReason, WssSessionError};
    use crate::wss_gateway::WssGateway;
    use crate::wss_session::run_wss_session;
    use orion_contracts::CancellationToken;
    use orion_transport_wss::{HandshakePolicy, RoomHub};
    use std::sync::{Arc, Mutex};
    use tokio::io::AsyncWriteExt;

    #[test]
    fn session_error_exposes_display_source_and_error_bounds() {
        fn assert_error_bounds<E: std::error::Error + Send + Sync + 'static>() {}
        assert_error_bounds::<WssSessionError>();

        let decode = WssSessionError::Decode(orion_transport_wss::WssError::Incomplete);
        assert_eq!(
            decode.to_string(),
            "websocket frame decode failed: incomplete websocket frame"
        );
        assert!(std::error::Error::source(&decode).is_some());
        assert!(std::error::Error::source(&WssSessionError::Io).is_none());
    }

    #[test]
    fn incomplete_frame_deadline_fires_lifecycle_and_error_hooks_exactly_once() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
        rt.block_on(async {
            let events = Arc::new(Mutex::new(Vec::<String>::new()));
            let ev_conn = Arc::clone(&events);
            let ev_disc = Arc::clone(&events);
            let ev_err = Arc::clone(&events);

            let hub = Arc::new(Mutex::new(RoomHub::new()));
            let gateway = Arc::new(
                WssGateway::new(HandshakePolicy::default(), hub)
                    .with_write_timeout_ms(200)
                    .with_incomplete_frame_timeout_ms(30)
                    .with_on_connect(move |cid| {
                        ev_conn.lock().expect("lock").push(format!("connect:{cid}"));
                    })
                    .with_on_disconnect(move |cid, reason| {
                        ev_disc
                            .lock()
                            .expect("lock")
                            .push(format!("disconnect:{cid}:{reason:?}"));
                    })
                    .with_error_handler(move |cid, err| {
                        if matches!(err, WssSessionError::IncompleteFrameTimeout) {
                            ev_err.lock().expect("lock").push(format!("err:{cid}:incomplete"));
                        }
                        None
                    }),
            );

            let (mut client, mut server) = tokio::io::duplex(4096);
            let cancel = CancellationToken::new();
            let gw = Arc::clone(&gateway);
            let handle = tokio::spawn(async move {
                run_wss_session(&mut server, gw, String::from("c-1"), cancel).await;
            });

            // Send masked text frame header declaring 10 payload bytes, then stall.
            client.write_all(&[0x81, 0x8A, 0x01, 0x02]).await.expect("partial write");
            handle.await.expect("session exited on incomplete deadline");

            let recorded = events.lock().expect("lock").clone();
            assert_eq!(
                recorded,
                vec![
                    String::from("connect:c-1"),
                    String::from("err:c-1:incomplete"),
                    format!("disconnect:c-1:{:?}", WssDisconnectReason::IncompleteFrameTimeout),
                ]
            );
        });
    }
}
