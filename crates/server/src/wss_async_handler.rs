//! Opt-in bounded asynchronous WebSocket message handler with read backpressure.

use std::sync::Arc;

use orion_contracts::ports::BoxFuture;
use orion_contracts::CancellationToken;
use orion_transport_wss::{WssFrame, WssFrameCodec, WssOpcode, WssRole};
use tokio::sync::{Semaphore, mpsc};

use crate::wss_session::WssOutbound;

/// Asynchronous callback invoked for inbound WebSocket text/binary/continuation frames.
pub type WssAsyncMessageHandler = Arc<
    dyn Fn(String, WssOpcode, Vec<u8>) -> BoxFuture<'static, Option<WssFrame>> + Send + Sync,
>;

/// RFC 6455 close code emitted when the async handler waiting queue overflows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum WssOverflowCloseCode {
    /// `1008` Policy Violation.
    PolicyViolation = 1008,
    /// `1013` Try Again Later.
    #[default]
    TryAgainLater = 1013,
}

impl WssOverflowCloseCode {
    /// Returns the numeric RFC 6455 close code.
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::PolicyViolation => 1008,
            Self::TryAgainLater => 1013,
        }
    }
}

/// Concurrency and queue bounds for [`WssAsyncMessageHandler`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct WssAsyncHandlerConfig {
    /// Maximum handler futures executing concurrently per WebSocket session.
    pub max_in_flight: usize,
    /// Maximum queued frames waiting for an execution slot before backpressure close.
    pub max_waiting: usize,
    /// Close code sent on queue overflow (`1008` or `1013`).
    pub overflow_close_code: WssOverflowCloseCode,
}

impl Default for WssAsyncHandlerConfig {
    fn default() -> Self {
        Self {
            max_in_flight: 8,
            max_waiting: 32,
            overflow_close_code: WssOverflowCloseCode::TryAgainLater,
        }
    }
}

impl WssAsyncHandlerConfig {
    /// Sets `max_in_flight` (clamped to at least `1`).
    #[must_use]
    pub const fn with_max_in_flight(mut self, max_in_flight: usize) -> Self {
        self.max_in_flight = if max_in_flight == 0 { 1 } else { max_in_flight };
        self
    }

    /// Sets `max_waiting` (clamped to at least `1`).
    #[must_use]
    pub const fn with_max_waiting(mut self, max_waiting: usize) -> Self {
        self.max_waiting = if max_waiting == 0 { 1 } else { max_waiting };
        self
    }

    /// Sets the close code emitted on queue overflow.
    #[must_use]
    pub const fn with_overflow_close_code(mut self, code: WssOverflowCloseCode) -> Self {
        self.overflow_close_code = code;
        self
    }
}

/// Non-blocking per-session dispatcher isolating slow async handlers from `Ping`/`Pong`.
pub(crate) struct WssAsyncDispatcher {
    tx: mpsc::Sender<(WssOpcode, Vec<u8>)>,
    overflow_code: u16,
    cancel: CancellationToken,
}

impl WssAsyncDispatcher {
    /// Spawns the bounded worker pump for one WebSocket session.
    pub(crate) fn spawn(
        client_id: String,
        handler: WssAsyncMessageHandler,
        config: WssAsyncHandlerConfig,
        outbound: mpsc::Sender<WssOutbound>,
        max_frame_bytes: usize,
        parent_cancel: &CancellationToken,
    ) -> Self {
        let waiting = config.max_waiting.max(1);
        let in_flight = config.max_in_flight.max(1);
        let (tx, mut rx) = mpsc::channel::<(WssOpcode, Vec<u8>)>(waiting);
        let cancel = parent_cancel.child();
        let pump_cancel = cancel.clone();
        let sem = Arc::new(Semaphore::new(in_flight));
        tokio::spawn(async move {
            loop {
                let item = tokio::select! {
                    biased;
                    () = pump_cancel.wait() => break,
                    next = rx.recv() => match next {
                        Some(frame) => frame,
                        None => break,
                    },
                };
                let permit = tokio::select! {
                    biased;
                    () = pump_cancel.wait() => break,
                    acquired = Arc::clone(&sem).acquire_owned() => match acquired {
                        Ok(p) => p,
                        Err(_) => break,
                    },
                };
                let (opcode, payload) = item;
                let handler = Arc::clone(&handler);
                let cid = client_id.clone();
                let out_tx = outbound.clone();
                let task_cancel = pump_cancel.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let reply = tokio::select! {
                        biased;
                        () = task_cancel.wait() => None,
                        res = handler(cid, opcode, payload) => res,
                    };
                    if let Some(reply) = reply {
                        let codec = WssFrameCodec::new(WssRole::Server, max_frame_bytes);
                        let encoded = codec.encode(&reply, None);
                        let _ = out_tx.try_send(WssOutbound::RawFrame(encoded));
                    }
                });
            }
        });
        Self {
            tx,
            overflow_code: config.overflow_close_code.code(),
            cancel,
        }
    }

    /// Submits one inbound frame without blocking; returns the overflow close code when full.
    pub(crate) fn try_submit(&self, opcode: WssOpcode, payload: Vec<u8>) -> Result<(), u16> {
        match self.tx.try_send((opcode, payload)) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_) | mpsc::error::TrySendError::Closed(_)) => {
                Err(self.overflow_code)
            }
        }
    }
}

impl Drop for WssAsyncDispatcher {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overflow_returns_configured_close_code_without_blocking() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
        rt.block_on(async {
            let (gate_tx, _gate_rx) = tokio::sync::Notify::new().pipe_pair();
            let _ = gate_tx;
            let notify = Arc::new(tokio::sync::Notify::new());
            let blocker = Arc::clone(&notify);
            let handler: WssAsyncMessageHandler = Arc::new(move |_cid, _op, _body| {
                let b = Arc::clone(&blocker);
                Box::pin(async move {
                    b.notified().await;
                    None
                })
            });
            let (out_tx, _out_rx) = mpsc::channel(8);
            let cancel = CancellationToken::new();
            let cfg = WssAsyncHandlerConfig::default()
                .with_max_in_flight(1)
                .with_max_waiting(1)
                .with_overflow_close_code(WssOverflowCloseCode::PolicyViolation);
            let disp = WssAsyncDispatcher::spawn(
                String::from("c1"),
                handler,
                cfg,
                out_tx,
                4096,
                &cancel,
            );
            assert!(disp.try_submit(WssOpcode::Text, b"a".to_vec()).is_ok());
            // Give pump a turn to pop first item into in-flight slot, then fill waiting queue.
            tokio::task::yield_now().await;
            let _ = disp.try_submit(WssOpcode::Text, b"b".to_vec());
            let overflow = disp.try_submit(WssOpcode::Text, b"c".to_vec());
            assert_eq!(overflow, Err(1008), "overflow must return configured close code");
            notify.notify_waiters();
        });
    }

    trait NotifyPairExt {
        fn pipe_pair(self) -> (Self, ()) where Self: Sized { (self, ()) }
    }
    impl NotifyPairExt for tokio::sync::Notify {}
}
