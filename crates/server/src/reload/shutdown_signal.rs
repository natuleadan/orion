//! Idempotent shutdown signal fan-in with pre-drain readiness flip.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use orion_contracts::{BoxFuture, CancellationToken};
use orion_runtime::LifecycleEvent;

use crate::http_probe::probe_state;
use orion_mux::mux::ProbeState;
use crate::reload::{ReloadSignal, SignalReceiver};

type ShutdownObserver = Arc<dyn Fn(LifecycleEvent) + Send + Sync>;

/// Signal stream with an explicit end, so duplicate bursts are deterministic.
pub trait ShutdownSignalSource: Send {
    /// Waits for the next signal, returning `None` when the stream ends.
    fn recv_shutdown_signal(&mut self) -> BoxFuture<'_, Option<ReloadSignal>>;
}

impl ShutdownSignalSource for SignalReceiver {
    fn recv_shutdown_signal(&mut self) -> BoxFuture<'_, Option<ReloadSignal>> {
        Box::pin(async move { Some(self.recv().await) })
    }
}

/// Emits `PreShutdown` once and moves `/_ready` to `503` before draining.
pub struct ShutdownCoordinator {
    token: CancellationToken,
    before_emitted: AtomicBool,
    observer: Option<ShutdownObserver>,
}

impl core::fmt::Debug for ShutdownCoordinator {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ShutdownCoordinator")
            .field("before_emitted", &self.before_emitted)
            .finish_non_exhaustive()
    }
}

impl ShutdownCoordinator {
    /// Creates a coordinator bound to the application cancellation token.
    #[must_use]
    pub fn new(token: CancellationToken) -> Self {
        Self {
            token,
            before_emitted: AtomicBool::new(false),
            observer: None,
        }
    }

    /// Installs the observer invoked with [`LifecycleEvent::PreShutdown`].
    #[must_use]
    pub fn with_observer(
        mut self,
        observer: impl Fn(LifecycleEvent) + Send + Sync + 'static,
    ) -> Self {
        self.observer = Some(Arc::new(observer));
        self
    }

    /// Reports whether the pre-shutdown hook already fired.
    #[must_use]
    pub fn before_emitted(&self) -> bool {
        self.before_emitted.load(Ordering::Acquire)
    }

    /// Flips readiness and emits the pre-shutdown hook on the first call only.
    pub fn begin_shutdown(&self) -> bool {
        if self.before_emitted.swap(true, Ordering::AcqRel) {
            return false;
        }
        self.token.cancel();
        if let Some(observer) = &self.observer {
            observer(LifecycleEvent::PreShutdown);
        }
        true
    }

    /// Returns the readiness state used by the administrative probe.
    #[must_use]
    pub fn ready_state(&self) -> ProbeState {
        probe_state(&self.token)
    }
}

/// Maps a termination signal onto the idempotent coordinator.
pub fn handle_shutdown_signal(
    signal: ReloadSignal,
    coordinator: &ShutdownCoordinator,
) -> bool {
    match signal {
        ReloadSignal::Hangup => false,
        ReloadSignal::Terminate | ReloadSignal::Interrupt => coordinator.begin_shutdown(),
    }
}

/// Consumes a signal stream, treating duplicate termination signals as no-ops.
pub async fn drive_shutdown_idempotent<S: ShutdownSignalSource>(
    source: &mut S,
    coordinator: &ShutdownCoordinator,
) {
    while let Some(signal) = source.recv_shutdown_signal().await {
        handle_shutdown_signal(signal, coordinator);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use orion_mux::mux::ProtocolMux;

    use super::*;

    struct FakeSource {
        signals: Vec<Option<ReloadSignal>>,
    }

    impl ShutdownSignalSource for FakeSource {
        fn recv_shutdown_signal(&mut self) -> BoxFuture<'_, Option<ReloadSignal>> {
            let next = self.signals.remove(0);
            Box::pin(async move { next })
        }
    }

    #[test]
    fn duplicate_signals_emit_pre_shutdown_once_and_flip_readiness() {
        let token = CancellationToken::new();
        let emitted = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&emitted);
        let coordinator = ShutdownCoordinator::new(token.clone()).with_observer(move |hook| {
            assert_eq!(hook, LifecycleEvent::PreShutdown);
            counter.fetch_add(1, Ordering::SeqCst);
        });
        let mut source = FakeSource {
            signals: vec![
                Some(ReloadSignal::Terminate),
                Some(ReloadSignal::Interrupt),
                None,
            ],
        };
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime")
            .block_on(drive_shutdown_idempotent(&mut source, &coordinator));
        assert_eq!(emitted.load(Ordering::SeqCst), 1, "duplicate signals are coalesced");
        assert!(coordinator.before_emitted(), "pre-shutdown hook was emitted");
        assert!(token.is_cancelled(), "drain was requested");
        assert_eq!(
            ProtocolMux::handle_admin_probe("/_ready", coordinator.ready_state()),
            Some((503, "draining")),
            "readiness must be 503 before draining"
        );
    }
}
