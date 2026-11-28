//! Ephemeral isolated `TestHarness` tracking spawned async tasks and zero-leak `.shutdown()`.

use std::collections::BTreeMap;
use std::future::Future;

use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Isolated ephemeral test harness ensuring zero leaked async tasks on `.shutdown()`.
#[derive(Debug)]
pub struct TestHarness {
    overrides: BTreeMap<String, String>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl Default for TestHarness {
    fn default() -> Self {
        Self::new()
    }
}

impl TestHarness {
    /// Creates an isolated [`TestHarness`] with no shared global state.
    pub fn new() -> Self {
        let (shutdown_tx, _rx) = watch::channel(false);
        Self {
            overrides: BTreeMap::new(),
            shutdown_tx,
            tasks: Vec::new(),
        }
    }

    /// Registers an isolated configuration/provider override for this test instance.
    #[must_use]
    pub fn with_override(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.overrides.insert(key.into(), value.into());
        self
    }

    /// Reads an override value.
    pub fn get_override(&self, key: &str) -> Option<&str> {
        self.overrides.get(key).map(String::as_str)
    }

    /// Subscribes to the harness shutdown signal.
    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    /// Spawns a tracked background task owned by this harness.
    pub fn spawn_tracked<F>(&mut self, fut: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.tasks.push(tokio::spawn(fut));
    }

    /// Signals shutdown and awaits every tracked task, asserting zero task leaks.
    ///
    /// # Panics
    ///
    /// Panics if any tracked task panicked before or during shutdown.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        for handle in self.tasks.drain(..) {
            handle.await.expect("tracked harness task must exit cleanly");
        }
    }
}
