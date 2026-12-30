//! Client-side [`BatchCoalescer`] with per-caller cancellation isolation.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use orion_contracts::ports::BoxFuture;
use orion_contracts::{CancellationToken, DomainError, ErrorKind};
use tokio::sync::{Mutex, oneshot};

/// Configuration for [`BatchCoalescer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct BatchCoalescerConfig {
    /// Maximum number of requests coalesced into a single transport batch.
    pub max_batch_size: usize,
    /// Maximum coalescing window in milliseconds before flushing a partial batch.
    pub max_wait_ms: u64,
}

impl Default for BatchCoalescerConfig {
    fn default() -> Self {
        Self {
            max_batch_size: 16,
            max_wait_ms: 5,
        }
    }
}

/// Async transport executor receiving a coalesced batch and a shared cancellation token.
///
/// The shared [`CancellationToken`] is cancelled **only** when every caller in the batch
/// has cancelled its own token.
pub type BatchTransportFn<Req, Resp> = Arc<
    dyn Fn(Vec<Req>, CancellationToken) -> BoxFuture<'static, Result<Vec<Resp>, DomainError>>
        + Send
        + Sync,
>;

struct PendingItem<Req, Resp> {
    req: Req,
    caller_cancel: CancellationToken,
    reply: oneshot::Sender<Result<Resp, DomainError>>,
}

struct PendingState<Req, Resp> {
    items: Vec<PendingItem<Req, Resp>>,
    timer_armed: bool,
    generation: u64,
}

/// Coalesces concurrent outbound requests into bounded batches without cross-caller cancel poisoning.
pub struct BatchCoalescer<Req, Resp> {
    config: BatchCoalescerConfig,
    transport: BatchTransportFn<Req, Resp>,
    pending: Arc<Mutex<PendingState<Req, Resp>>>,
}

impl<Req, Resp> std::fmt::Debug for BatchCoalescer<Req, Resp> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BatchCoalescer")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl<Req: Send + 'static, Resp: Send + 'static> BatchCoalescer<Req, Resp> {
    /// Creates a new [`BatchCoalescer`].
    #[must_use]
    pub fn new(config: BatchCoalescerConfig, transport: BatchTransportFn<Req, Resp>) -> Self {
        Self {
            config: BatchCoalescerConfig {
                max_batch_size: config.max_batch_size.max(1),
                max_wait_ms: config.max_wait_ms,
            },
            transport,
            pending: Arc::new(Mutex::new(PendingState {
                items: Vec::new(),
                timer_armed: false,
                generation: 0,
            })),
        }
    }

    /// Enqueues `req` under `caller_cancel` and awaits its individual response.
    ///
    /// Cancelling `caller_cancel` rejects only this caller unless every sibling in the same
    /// batch also cancels, in which case the shared transport token is cancelled.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if `caller_cancel` fires, the transport fails, or batch arity mismatches.
    pub async fn call(
        &self,
        req: Req,
        caller_cancel: CancellationToken,
    ) -> Result<Resp, DomainError> {
        if caller_cancel.is_cancelled() {
            return Err(DomainError::new(
                ErrorKind::Cancelled,
                "BATCH_CALLER_CANCELLED",
                "batch caller cancelled before enqueue",
            ));
        }
        let (tx, rx) = oneshot::channel();
        let immediate_batch = {
            let mut state = self.pending.lock().await;
            state.items.push(PendingItem {
                req,
                caller_cancel: caller_cancel.clone(),
                reply: tx,
            });
            if state.items.len() >= self.config.max_batch_size {
                state.timer_armed = false;
                state.generation = state.generation.wrapping_add(1);
                Some(std::mem::take(&mut state.items))
            } else {
                if !state.timer_armed {
                    state.timer_armed = true;
                    let armed_gen = state.generation;
                    let pending = Arc::clone(&self.pending);
                    let transport = Arc::clone(&self.transport);
                    let wait = Duration::from_millis(self.config.max_wait_ms);
                    tokio::spawn(async move {
                        tokio::time::sleep(wait).await;
                        let batch = {
                            let mut st = pending.lock().await;
                            if st.generation != armed_gen {
                                return;
                            }
                            st.timer_armed = false;
                            st.generation = st.generation.wrapping_add(1);
                            std::mem::take(&mut st.items)
                        };
                        if !batch.is_empty() {
                            dispatch_batch(batch, transport);
                        }
                    });
                }
                None
            }
        };
        if let Some(batch) = immediate_batch {
            dispatch_batch(batch, Arc::clone(&self.transport));
        }

        tokio::select! {
            res = rx => match res {
                Ok(inner) => inner,
                Err(_) => Err(DomainError::new(
                    ErrorKind::Unavailable,
                    "BATCH_DISPATCH_DROPPED",
                    "batch transport dropped before replying",
                )),
            },
            () = caller_cancel.wait() => Err(DomainError::new(
                ErrorKind::Cancelled,
                "BATCH_CALLER_CANCELLED",
                "batch caller cancelled",
            )),
        }
    }
}

fn dispatch_batch<Req: Send + 'static, Resp: Send + 'static>(
    batch: Vec<PendingItem<Req, Resp>>,
    transport: BatchTransportFn<Req, Resp>,
) {
    let shared_cancel = CancellationToken::new();
    let remaining = Arc::new(AtomicUsize::new(batch.len()));
    let mut reqs = Vec::with_capacity(batch.len());
    let mut replies = Vec::with_capacity(batch.len());
    let mut watcher_handles = Vec::with_capacity(batch.len());

    for item in batch {
        reqs.push(item.req);
        replies.push(item.reply);
        let caller_tok = item.caller_cancel;
        let rem = Arc::clone(&remaining);
        let batch_tok = shared_cancel.clone();
        watcher_handles.push(tokio::spawn(async move {
            caller_tok.wait().await;
            if rem.fetch_sub(1, Ordering::AcqRel) == 1 {
                batch_tok.cancel();
            }
        }));
    }

    tokio::spawn(async move {
        let outcome = transport(reqs, shared_cancel).await;
        for h in watcher_handles {
            h.abort();
        }
        match outcome {
            Ok(resps) if resps.len() == replies.len() => {
                for (tx, resp) in replies.into_iter().zip(resps) {
                    let _ = tx.send(Ok(resp));
                }
            }
            Ok(_) => {
                for tx in replies {
                    let _ = tx.send(Err(DomainError::new(
                        ErrorKind::Internal,
                        "BATCH_ARITY_MISMATCH",
                        "batch response count did not match request count",
                    )));
                }
            }
            Err(err) => {
                for tx in replies {
                    let _ = tx.send(Err(err.clone()));
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::{BatchCoalescer, BatchCoalescerConfig};
    use orion_contracts::{CancellationToken, DomainError, ErrorKind};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    #[test]
    fn coalesces_batch_and_isolates_single_caller_cancellation() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let transport_cancelled = Arc::new(AtomicBool::new(false));
            let started = Arc::new(tokio::sync::Notify::new());
            let calls_c = Arc::clone(&calls);
            let tc_c = Arc::clone(&transport_cancelled);
            let started_c = Arc::clone(&started);
            let coalescer = Arc::new(BatchCoalescer::new(
                BatchCoalescerConfig {
                    max_batch_size: 2,
                    max_wait_ms: 50,
                },
                Arc::new(move |reqs: Vec<u32>, shared_cancel: CancellationToken| {
                    let cc = Arc::clone(&calls_c);
                    let tc = Arc::clone(&tc_c);
                    let st = Arc::clone(&started_c);
                    Box::pin(async move {
                        cc.fetch_add(1, Ordering::Relaxed);
                        st.notify_one();
                        tokio::time::sleep(Duration::from_millis(15)).await;
                        if shared_cancel.is_cancelled() {
                            tc.store(true, Ordering::Release);
                            return Err(DomainError::new(ErrorKind::Cancelled, "CANCELLED", "all cancelled"));
                        }
                        Ok(reqs.into_iter().map(|n| n * 10).collect::<Vec<u32>>())
                    })
                }),
            ));

            let c1 = CancellationToken::new();
            let c2 = CancellationToken::new();
            let c1_trigger = c1.clone();
            let co1 = Arc::clone(&coalescer);
            let co2 = Arc::clone(&coalescer);
            let h1 = tokio::spawn(async move { co1.call(2, c1).await });
            let h2 = tokio::spawn(async move { co2.call(5, c2).await });
            started.notified().await;
            c1_trigger.cancel();

            assert!(h1.await.expect("join1").is_err(), "cancelled caller gets error");
            assert_eq!(h2.await.expect("join2").expect("sibling succeeds"), 50);
            assert_eq!(calls.load(Ordering::Relaxed), 1, "both coalesced into 1 transport batch");
            assert!(!transport_cancelled.load(Ordering::Acquire), "single cancel must not cancel transport");
        });
    }
}
