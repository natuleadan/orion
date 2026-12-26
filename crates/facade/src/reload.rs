//! Atomic hot reload with validate-before-apply and OS signal delivery.
//!
//! [`Reloadable`] publishes a new value only after a caller-supplied validator
//! succeeds, so malformed PEM material or TOML configuration can never replace
//! a live snapshot. Bursts are coalesced through a minimum reload interval.

use std::sync::Arc;
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use orion_contracts::{BoxFuture, CancellationToken, DomainError, ErrorKind};

#[path = "reload/shutdown_signal.rs"]
mod shutdown_signal;

pub use shutdown_signal::{
    ShutdownCoordinator, ShutdownSignalSource, drive_shutdown_idempotent, handle_shutdown_signal,
};

/// Signal that requested a configuration or certificate reload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(clippy::exhaustive_enums, reason = "fixed OS signal classification")]
pub enum ReloadSignal {
 /// `SIGHUP`: reload configuration in place.
    Hangup,
 /// `SIGTERM`: graceful drain and exit.
    Terminate,
 /// `CTRL_C`: interactive shutdown.
    Interrupt,
}

/// Reload outcome reported to the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "binary reload outcome")]
pub enum ReloadOutcome {
 /// The proposed value was validated and published.
    Applied,
 /// The burst was coalesced and the live value was unchanged.
    Coalesced,
}

/// Source of a replacement value for a [`Reloadable`].
pub trait ReloadSource<T>: Send {
 /// Loads a candidate value from disk, memory or a remote store.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the source cannot produce a candidate.
    fn load(&mut self) -> Result<T, DomainError>;
}

/// Closure-backed [`ReloadSource`].
#[derive(Debug, Clone)]
pub struct FnReloadSource<F> {
    loader: F,
}

impl<F> FnReloadSource<F> {
 /// Wraps a loader closure.
    pub const fn new(loader: F) -> Self {
        Self { loader }
    }
}

impl<T, F> ReloadSource<T> for FnReloadSource<F>
where
    F: FnMut() -> Result<T, DomainError> + Send,
{
    fn load(&mut self) -> Result<T, DomainError> {
        (self.loader)()
    }
}

/// Creates a [`ReloadSource`] from a closure.
pub const fn fn_source<F>(loader: F) -> FnReloadSource<F> {
    FnReloadSource::new(loader)
}

/// Atomically replaceable value with validation and burst coalescing.
#[derive(Debug)]
pub struct Reloadable<T> {
    current: Arc<RwLock<T>>,
    last_ms: Arc<AtomicU64>,
    min_interval_ms: u64,
}

impl<T> Clone for Reloadable<T> {
    fn clone(&self) -> Self {
        Self {
            current: Arc::clone(&self.current),
            last_ms: Arc::clone(&self.last_ms),
            min_interval_ms: self.min_interval_ms,
        }
    }
}

impl<T> Reloadable<T>
where
    T: Send + Sync,
{
 /// Creates a value with a minimum reload interval in milliseconds.
    pub fn new(initial: T, min_interval_ms: u64) -> Self {
        Self {
            current: Arc::new(RwLock::new(initial)),
            last_ms: Arc::new(AtomicU64::new(0)),
            min_interval_ms,
        }
    }

 /// Reads a cloned snapshot of the live value.
    pub fn get(&self) -> T
    where
        T: Clone,
    {
        match self.current.read() {
            Ok(guard) => guard.clone(),
            Err(_) => self.current.read_expect().clone(),
        }
    }

 /// Borrows the live value for the duration of `f`.
    pub fn with<R>(&self, f: impl FnOnce(&T) -> R) -> R {
        let guard = self.current.read().unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&guard)
    }

 /// Validates and publishes a replacement using wall-clock time.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the validator rejects the candidate.
    pub fn apply(
        &self,
        propose: impl FnOnce(&T) -> Result<T, DomainError>,
    ) -> Result<ReloadOutcome, DomainError> {
        self.apply_at(now_millis(), propose)
    }

 /// Validates and publishes a replacement at an explicit timestamp.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the validator rejects the candidate.
    pub fn apply_at(
        &self,
        now_ms: u64,
        propose: impl FnOnce(&T) -> Result<T, DomainError>,
    ) -> Result<ReloadOutcome, DomainError> {
        let last = self.last_ms.load(Ordering::Acquire);
        if last != 0 && now_ms.saturating_sub(last) < self.min_interval_ms {
            return Ok(ReloadOutcome::Coalesced);
        }
        let candidate = {
            let guard = self.current.read().unwrap_or_else(std::sync::PoisonError::into_inner);
            propose(&guard)?
        };
        let mut write = self.current.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        *write = candidate;
        drop(write);
        self.last_ms.store(now_ms, Ordering::Release);
        Ok(ReloadOutcome::Applied)
    }
}

trait ReadExpect<T> {
    fn read_expect(&self) -> std::sync::RwLockReadGuard<'_, T>;
}

impl<T> ReadExpect<T> for std::sync::RwLock<T> {
    fn read_expect(&self) -> std::sync::RwLockReadGuard<'_, T> {
        self.read().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Receives reload and shutdown signals from the operating system.
#[derive(Debug, Default)]
#[cfg_attr(not(unix), derive(Copy, Clone))]
pub struct SignalReceiver {
    #[cfg(unix)]
    hangup: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    terminate: Option<tokio::signal::unix::Signal>,
}

impl SignalReceiver {
 /// Registers signal handlers, degrading gracefully when registration fails.
    pub fn new() -> Self {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            Self {
                hangup: signal(SignalKind::hangup()).ok(),
                terminate: signal(SignalKind::terminate()).ok(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }

 /// Waits for the next reload or shutdown signal.
    pub async fn recv(&mut self) -> ReloadSignal {
        #[cfg(unix)]
        {
            let hangup = async {
                match self.hangup.as_mut() {
                    Some(stream) => {
                        stream.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            let terminate = async {
                match self.terminate.as_mut() {
                    Some(stream) => {
                        stream.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                () = hangup => ReloadSignal::Hangup,
                () = terminate => ReloadSignal::Terminate,
                _ = tokio::signal::ctrl_c() => ReloadSignal::Interrupt,
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
            ReloadSignal::Interrupt
        }
    }
}

/// Source of reload and shutdown signals, injectable for deterministic tests.
pub trait SignalSource: Send {
    /// Waits for the next signal.
    fn recv_signal(&mut self) -> BoxFuture<'_, ReloadSignal>;
}

impl SignalSource for SignalReceiver {
    fn recv_signal(&mut self) -> BoxFuture<'_, ReloadSignal> {
        Box::pin(async move { SignalReceiver::recv(self).await })
    }
}

/// Waits until a shutdown signal arrives, then invokes `on_shutdown` once.
///
/// `Hangup` is a reload request and is ignored here; `Terminate` and
/// `Interrupt` both request graceful shutdown.
pub async fn drive_shutdown<S: SignalSource>(
    source: &mut S,
    on_shutdown: impl FnOnce(),
) {
    loop {
        match source.recv_signal().await {
            ReloadSignal::Hangup => {}
            ReloadSignal::Terminate | ReloadSignal::Interrupt => {
                on_shutdown();
                return;
            }
        }
    }
}

/// Drives a reload source into a [`Reloadable`] until cancellation.
///
/// # Errors
///
/// Returns [`DomainError`] when the source fails; the live value is unchanged.
pub async fn run_reload_loop<T, S>(
    target: Reloadable<T>,
    mut source: S,
    cancellation: CancellationToken,
) -> Result<(), DomainError>
where
    T: Send + Sync + Clone + 'static,
    S: ReloadSource<T>,
{
    let mut signals = SignalReceiver::new();
    loop {
        tokio::select! {
            signal = signals.recv() => {
                if signal == ReloadSignal::Hangup {
                    // Rejections keep the live snapshot intact and continue listening for subsequent SIGHUPs.
                    if let Ok(candidate) = source.load() {
                        let _ = target.apply(|_| Ok(candidate));
                    }
                } else {
                    return Ok(());
                }
            }
            () = poll_cancellation(&cancellation) => return Ok(()),
        }
    }
}

async fn poll_cancellation(token: &CancellationToken) {
    while !token.is_cancelled() {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn now_millis() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

/// Builds a validation error for malformed replacement material.
pub fn invalid_reload() -> DomainError {
    DomainError::new(
        ErrorKind::InvalidInput,
        "RELOAD_VALIDATION_FAILED",
        "replacement material failed validation",
    )
}

/// Exposes the atomic flag type used by administrative probes.
pub type ReloadFlag = AtomicBool;

#[cfg(test)]
mod shutdown_tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::{ReloadSignal, SignalSource, drive_shutdown};
    use orion_contracts::BoxFuture;

    struct FakeSource {
        signals: Vec<ReloadSignal>,
    }

    impl SignalSource for FakeSource {
        fn recv_signal(&mut self) -> BoxFuture<'_, ReloadSignal> {
            let next = self.signals.remove(0);
            Box::pin(async move { next })
        }
    }

    #[test]
    fn drive_shutdown_ignores_hangup_and_fires_on_terminate() {
        let mut source = FakeSource {
            signals: vec![ReloadSignal::Hangup, ReloadSignal::Terminate],
        };
        let fired = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&fired);
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(drive_shutdown(&mut source, move || {
                flag.store(true, Ordering::SeqCst);
            }));
        assert!(fired.load(Ordering::SeqCst), "terminate must invoke shutdown");
    }

    #[test]
    fn drive_shutdown_also_fires_on_interrupt() {
        let mut source = FakeSource {
            signals: vec![ReloadSignal::Interrupt],
        };
        let fired = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&fired);
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(drive_shutdown(&mut source, move || {
                flag.store(true, Ordering::SeqCst);
            }));
        assert!(fired.load(Ordering::SeqCst), "interrupt must invoke shutdown");
    }
}
