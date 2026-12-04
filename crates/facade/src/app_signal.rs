//! Wires shutdown signals into the application cancellation token.

use orion_contracts::CancellationToken;

use crate::builder::AppBuilder;
use crate::reload::{SignalReceiver, drive_shutdown};

impl AppBuilder {
    /// Sets the unified drain timeout used by every listener.
    #[must_use]
    pub fn with_shutdown_drain_ms(mut self, drain_ms: u64) -> Self {
        self.shutdown_drain_ms = drain_ms;
        self
    }
}

/// Spawns a task that cancels `token` on `SIGTERM` or `Ctrl-C`.
pub(crate) fn spawn_shutdown(token: CancellationToken) {
    tokio::spawn(async move {
        let mut source = SignalReceiver::new();
        drive_shutdown(&mut source, move || token.cancel()).await;
    });
}
