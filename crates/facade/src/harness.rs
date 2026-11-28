//! Ephemeral isolated `TestHarness` tracking spawned async tasks and zero-leak `.shutdown()`.

use std::collections::BTreeMap;
use std::future::Future;
use std::time::Duration;

use orion_contracts::{DomainError, ErrorKind};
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

    /// Signals shutdown and awaits every tracked task with a bounded timeout.
    ///
    /// Leaked tasks are aborted and reported as an error instead of hanging the test.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if a tracked task panics or exceeds `timeout_ms`.
    pub async fn drain(mut self, timeout_ms: u64) -> Result<usize, DomainError> {
        let _ = self.shutdown_tx.send(true);
        let mut joined = 0_usize;
        let mut leaked = false;
        for mut handle in self.tasks.drain(..) {
            match tokio::time::timeout(Duration::from_millis(timeout_ms), &mut handle).await {
                Ok(Ok(())) => joined += 1,
                Ok(Err(_)) => {
                    leaked = true;
                }
                Err(_) => {
                    handle.abort();
                    let _ = handle.await;
                    leaked = true;
                }
            }
        }
        if leaked {
            return Err(DomainError::new(
                ErrorKind::Unavailable,
                "FACADE_HARNESS_TASK_LEAK",
                "tracked harness task failed to exit cleanly",
            ));
        }
        Ok(joined)
    }

    /// Signals shutdown with the default two-second leak deadline.
    ///
    /// # Panics
    ///
    /// Panics if a tracked task panics or leaks past the deadline.
    pub async fn shutdown(self) {
        self.drain(2_000)
            .await
            .expect("tracked harness tasks must exit cleanly");
    }
}
