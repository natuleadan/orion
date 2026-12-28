//! Fail-closed session vault adapter over an async byte KV connection.

use std::format;
use std::string::String;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use orion_contracts::kv_port::KvConnectionPort;

use crate::error::AccessFailure;
use crate::session_store::{SessionRecord, SessionVaultPort};

const DEFAULT_BRIDGE_TIMEOUT_MS: u64 = 5_000;

struct Signal {
    woken: Mutex<bool>,
    condvar: Condvar,
}

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if let Ok(mut woken) = self.woken.lock() {
            *woken = true;
        }
        self.condvar.notify_one();
    }
}

fn block_on_bounded<F: core::future::Future>(future: F, timeout: Duration) -> Option<F::Output> {
    let signal = Arc::new(Signal { woken: Mutex::new(false), condvar: Condvar::new() });
    let waker = Waker::from(Arc::clone(&signal));
    let mut context = Context::from_waker(&waker);
    let mut future = core::pin::pin!(future);
    let started = Instant::now();
    let deadline = started.checked_add(timeout).unwrap_or(started);
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return Some(output);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let mut woken = signal.woken.lock().unwrap_or_else(PoisonError::into_inner);
        if !*woken {
            let (guard, _) = signal
                .condvar
                .wait_timeout(woken, remaining)
                .unwrap_or_else(PoisonError::into_inner);
            woken = guard;
        }
        *woken = false;
        drop(woken);
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return Some(output);
        }
        if Instant::now() >= deadline {
            return None;
        }
    }
}

impl<K: KvConnectionPort> core::fmt::Debug for KvSessionVault<K> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KvSessionVault")
            .field("namespace", &self.namespace)
            .field("bridge_timeout_ms", &self.bridge_timeout_ms)
            .finish_non_exhaustive()
    }
}

/// Session vault backed by a consumer KV connection; failures fail closed.
///
/// Writes map every KV error or bridge timeout to
/// [`AccessFailure::StoreUnavailable`] without echoing backend messages or
/// credentials; reads fail closed as missing/revoked on error, timeout or
/// corrupt payload.
///
/// The synchronous [`SessionVaultPort`] methods bridge async KV futures by
/// blocking the calling thread for at most `bridge_timeout_ms`; invoke them
/// from blocking or dedicated threads rather than a single-threaded async
/// reactor.
pub struct KvSessionVault<K: KvConnectionPort> {
    connection: Arc<K>,
    namespace: String,
    idle_ttl_secs: u64,
    abs_ttl_secs: u64,
    bridge_timeout_ms: u64,
}

impl<K: KvConnectionPort> KvSessionVault<K> {
    /// Creates a fail-closed vault namespace under `namespace` with idle/absolute TTLs.
    #[must_use]
    pub fn new(connection: Arc<K>, namespace: impl Into<String>, idle_ttl_secs: u64, abs_ttl_secs: u64) -> Self {
        Self {
            connection,
            namespace: namespace.into(),
            idle_ttl_secs,
            abs_ttl_secs,
            bridge_timeout_ms: DEFAULT_BRIDGE_TIMEOUT_MS,
        }
    }

    /// Overrides the bounded synchronous-to-async bridge timeout.
    #[must_use]
    pub fn with_bridge_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.bridge_timeout_ms = timeout_ms.max(1);
        self
    }

    fn key(&self, session_id: &str) -> String {
        format!("{}:{}", self.namespace, session_id)
    }

    fn timeout(&self) -> Duration {
        Duration::from_millis(self.bridge_timeout_ms)
    }
}

impl<K: KvConnectionPort + 'static> SessionVaultPort for KvSessionVault<K> {
    fn save(&mut self, session_id: &str, subject: &str, now_secs: u64) -> Result<(), AccessFailure> {
        let record = SessionRecord {
            subject: String::from(subject),
            abs_expires_at: now_secs.saturating_add(self.abs_ttl_secs),
            idle_expires_at: now_secs.saturating_add(self.idle_ttl_secs),
        };
        let bytes = record.encode_kv()?;
        let ttl_secs = self.abs_ttl_secs.min(self.idle_ttl_secs);
        let ttl_ms = ttl_secs.saturating_mul(1_000);
        let key = self.key(session_id);
        let future = self.connection.set(&key, &bytes, ttl_ms);
        match block_on_bounded(future, self.timeout()) {
            Some(Ok(())) => Ok(()),
            Some(Err(_)) | None => Err(AccessFailure::StoreUnavailable),
        }
    }

    fn remove(&mut self, session_id: &str) -> Option<SessionRecord> {
        let key = self.key(session_id);
        let future = self.connection.get(&key);
        let Some(Ok(Some(bytes))) = block_on_bounded(future, self.timeout()) else {
            return None;
        };
        let record = SessionRecord::decode_kv(&bytes).ok()?;
        let future = self.connection.delete(&key);
        match block_on_bounded(future, self.timeout()) {
            Some(Ok(_)) => Some(record),
            _ => None,
        }
    }

    fn get(&mut self, session_id: &str, now_secs: u64) -> Option<SessionRecord> {
        let key = self.key(session_id);
        let future = self.connection.get(&key);
        let Some(Ok(Some(bytes))) = block_on_bounded(future, self.timeout()) else {
            return None;
        };
        let record = SessionRecord::decode_kv(&bytes).ok()?;
        if now_secs >= record.abs_expires_at || now_secs >= record.idle_expires_at {
            return None;
        }
        Some(record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use orion_contracts::{BoxFuture, DomainError, ErrorKind};
    use std::borrow::ToOwned;
    use std::boxed::Box;
    use std::collections::BTreeMap;
    use std::string::String;
    use std::vec;
    use std::vec::Vec;

    enum Mode {
        Ok,
        Fail,
        Pending,
    }

    struct FakeKv {
        entries: Mutex<BTreeMap<String, Vec<u8>>>,
        mode: Mutex<Mode>,
    }

    impl FakeKv {
        fn new() -> Self {
            Self { entries: Mutex::new(BTreeMap::new()), mode: Mutex::new(Mode::Ok) }
        }
    }

    impl KvConnectionPort for FakeKv {
        fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, DomainError>> {
            let mode = match &*self.mode.lock().expect("mode") { Mode::Ok => 0, Mode::Fail => 1, Mode::Pending => 2 };
            let value = self.entries.lock().expect("entries").get(key).cloned();
            Box::pin(async move {
                match mode {
                    1 => Err(DomainError::new(ErrorKind::Unavailable, "KV", "redis://user:hunter2@db.internal timeout")),
                    2 => core::future::pending::<Result<Option<Vec<u8>>, DomainError>>().await,
                    _ => Ok(value),
                }
            })
        }
        fn set<'a>(&'a self, key: &'a str, value: &'a [u8], _ttl_ms: u64) -> BoxFuture<'a, Result<(), DomainError>> {
            let mode = match &*self.mode.lock().expect("mode") { Mode::Ok => 0, Mode::Fail => 1, Mode::Pending => 2 };
            let key = key.to_owned();
            let value = value.to_vec();
            Box::pin(async move {
                match mode {
                    1 => Err(DomainError::new(ErrorKind::Unavailable, "KV", "redis://user:hunter2@db.internal timeout")),
                    2 => core::future::pending::<Result<(), DomainError>>().await,
                    _ => { self.entries.lock().expect("entries").insert(key, value); Ok(()) }
                }
            })
        }
        fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<bool, DomainError>> {
            let removed = self.entries.lock().expect("entries").remove(key).is_some();
            Box::pin(async move { Ok(removed) })
        }
        fn incr<'a>(&'a self, _key: &'a str, _window_ms: u64) -> BoxFuture<'a, Result<u64, DomainError>> {
            Box::pin(async { Ok(1) })
        }
        fn delete_prefix<'a>(&'a self, prefix: &'a str) -> BoxFuture<'a, Result<u64, DomainError>> {
            let mut entries = self.entries.lock().expect("entries");
            let before = entries.len();
            entries.retain(|key, _| !key.starts_with(prefix));
            let removed = u64::try_from(before.saturating_sub(entries.len())).unwrap_or(u64::MAX);
            Box::pin(async move { Ok(removed) })
        }
    }

    #[test]
    fn session_vault_roundtrips_and_fails_closed_without_echoing_credentials() {
        let kv = Arc::new(FakeKv::new());
        let mut vault = KvSessionVault::new(Arc::clone(&kv), "sessions:v1", 60, 120).with_bridge_timeout_ms(20);
        vault.save("sid-1", "alice", 1_000).expect("save");
        let loaded = vault.get("sid-1", 1_010).expect("live session");
        assert_eq!(loaded.subject, "alice");
        assert!(vault.get("sid-1", 1_061).is_none(), "idle expiry hides record");
        assert_eq!(vault.remove("sid-1").expect("remove").subject, "alice");
        assert!(vault.remove("sid-1").is_none());

        *kv.mode.lock().expect("mode") = Mode::Fail;
        let err = vault.save("sid-2", "bob", 1_000).expect_err("fail closed");
        assert_eq!(err, AccessFailure::StoreUnavailable);
        let domain: DomainError = err.into();
        assert_eq!(domain.code(), "SESSION_STORE_UNAVAILABLE");
        assert!(!domain.message().contains("hunter2") && !domain.message().contains("db.internal"));

        *kv.mode.lock().expect("mode") = Mode::Pending;
        let started = Instant::now();
        assert_eq!(vault.save("sid-3", "bob", 1_000), Err(AccessFailure::StoreUnavailable));
        assert!(started.elapsed() >= Duration::from_millis(10), "bounded bridge waits then fails closed");
        assert!(vault.get("sid-3", 1_000).is_none());
    }

    #[test]
    fn corrupt_payload_reads_as_miss_and_save_invalid_input_is_preserved() {
        let kv = Arc::new(FakeKv::new());
        kv.entries.lock().expect("entries").insert(String::from("ns:bad"), vec![1, 2, 3]);
        let mut vault = KvSessionVault::new(kv, "ns", 60, 120);
        assert!(vault.get("bad", 1).is_none());
        vault.save("ok", "alice", 1).expect("save");
        assert_eq!(vault.get("ok", 2).expect("decoded").subject, "alice");
    }
}
