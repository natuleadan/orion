//! Deterministic fault-injecting [`KvConnectionPort`] driven by [`FaultSchedule`].

use std::collections::BTreeMap;
use std::sync::Mutex;

use orion_contracts::{BoxFuture, DomainError, ErrorKind, KvConnectionPort};

use crate::harness::harness_faults::{FaultAction, FaultSchedule};

/// In-memory [`KvConnectionPort`] double applying a deterministic [`FaultSchedule`]
/// to every operation (`get`, `set`, `delete`, `incr`, `delete_prefix`).
#[derive(Debug)]
pub struct FaultKvPort {
    schedule: Mutex<FaultSchedule>,
    store: Mutex<BTreeMap<String, Vec<u8>>>,
    calls: Mutex<u64>,
}

impl FaultKvPort {
    /// Creates a new fault-injecting KV port with `schedule`.
    #[must_use]
    pub const fn new(schedule: FaultSchedule) -> Self {
        Self {
            schedule: Mutex::new(schedule),
            store: Mutex::new(BTreeMap::new()),
            calls: Mutex::new(0),
        }
    }

    /// Returns total KV calls observed so far.
    #[must_use]
    pub fn calls(&self) -> u64 {
        self.calls
            .lock()
            .map_or(0, |guard| *guard)
    }

    #[expect(clippy::panic_in_result_fn, reason = "injected panic is the deterministic fault under test")]
    fn next_fault(&self) -> Result<FaultAction, DomainError> {
        {
            let mut calls = self.calls.lock().map_err(|_p| {
                DomainError::new(ErrorKind::Internal, "HARNESS_KV_LOCK", "kv call counter poisoned")
            })?;
            *calls = calls.saturating_add(1);
        }
        let action = {
            let mut sched = self.schedule.lock().map_err(|_p| {
                DomainError::new(ErrorKind::Internal, "HARNESS_KV_LOCK", "kv fault schedule poisoned")
            })?;
            sched.next_action()
        };
        match action {
            FaultAction::Cut => Err(DomainError::new(
                ErrorKind::Unavailable,
                "HARNESS_KV_CUT",
                "injected KV connection cut",
            )),
            FaultAction::Timeout => Err(DomainError::new(
                ErrorKind::Timeout,
                "HARNESS_KV_TIMEOUT",
                "injected KV operation timeout",
            )),
            FaultAction::Panic => panic!("injected KV fault panic"),
            other => Ok(other),
        }
    }
}

impl KvConnectionPort for FaultKvPort {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, DomainError>> {
        Box::pin(async move {
            let action = self.next_fault()?;
            let store = self.store.lock().map_err(|_p| {
                DomainError::new(ErrorKind::Internal, "HARNESS_KV_LOCK", "kv store lock poisoned")
            })?;
            let val = store.get(key).cloned().map(|bytes| match action {
                FaultAction::Truncate { keep } => bytes[..keep.min(bytes.len())].to_vec(),
                _ => bytes,
            });
            Ok(val)
        })
    }

    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        _ttl_ms: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            let action = self.next_fault()?;
            let mut store = self.store.lock().map_err(|_p| {
                DomainError::new(ErrorKind::Internal, "HARNESS_KV_LOCK", "kv store lock poisoned")
            })?;
            let stored = match action {
                FaultAction::Truncate { keep } => value[..keep.min(value.len())].to_vec(),
                _ => value.to_vec(),
            };
            store.insert(String::from(key), stored);
            Ok(())
        })
    }

    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<bool, DomainError>> {
        Box::pin(async move {
            let _ = self.next_fault()?;
            let mut store = self.store.lock().map_err(|_p| {
                DomainError::new(ErrorKind::Internal, "HARNESS_KV_LOCK", "kv store lock poisoned")
            })?;
            Ok(store.remove(key).is_some())
        })
    }

    fn incr<'a>(
        &'a self,
        key: &'a str,
        _window_ms: u64,
    ) -> BoxFuture<'a, Result<u64, DomainError>> {
        Box::pin(async move {
            let _ = self.next_fault()?;
            let mut store = self.store.lock().map_err(|_p| {
                DomainError::new(ErrorKind::Internal, "HARNESS_KV_LOCK", "kv store lock poisoned")
            })?;
            let next = match store.get(key) {
                Some(raw) => {
                    let s = core::str::from_utf8(raw).map_err(|_e| {
                        DomainError::new(ErrorKind::InvalidInput, "KV_NON_NUMERIC", "non-numeric counter")
                    })?;
                    let cur = s.parse::<u64>().map_err(|_e| {
                        DomainError::new(ErrorKind::InvalidInput, "KV_NON_NUMERIC", "non-numeric counter")
                    })?;
                    cur.saturating_add(1)
                }
                None => 1,
            };
            store.insert(String::from(key), next.to_string().into_bytes());
            Ok(next)
        })
    }

    fn delete_prefix<'a>(&'a self, prefix: &'a str) -> BoxFuture<'a, Result<u64, DomainError>> {
        Box::pin(async move {
            let _ = self.next_fault()?;
            let mut store = self.store.lock().map_err(|_p| {
                DomainError::new(ErrorKind::Internal, "HARNESS_KV_LOCK", "kv store lock poisoned")
            })?;
            let keys: Vec<String> = store
                .keys()
                .filter(|k| k.starts_with(prefix))
                .cloned()
                .collect();
            let count = u64::try_from(keys.len()).unwrap_or(u64::MAX);
            for k in keys {
                store.remove(&k);
            }
            Ok(count)
        })
    }
}

#[cfg(test)]
mod tests {
    use orion_contracts::{ErrorKind, KvConnectionPort};

    use super::FaultKvPort;
    use crate::harness::harness_faults::{FaultAction, FaultSchedule};

    #[test]
    fn fault_kv_port_applies_scripted_and_seeded_faults_deterministically() {
        let rt = tokio::runtime::Builder::new_current_thread().build().expect("rt");
        let kv = FaultKvPort::new(FaultSchedule::from_actions(vec![
            FaultAction::Pass,
            FaultAction::Timeout,
            FaultAction::Truncate { keep: 3 },
            FaultAction::Cut,
        ]));
        rt.block_on(async {
            kv.set("k", b"payload", 0).await.expect("set pass");
            let err = kv.get("k").await.expect_err("timeout");
            assert_eq!(err.kind(), ErrorKind::Timeout);
            assert_eq!(kv.get("k").await.expect("truncated"), Some(b"pay".to_vec()));
            let cut = kv.delete("k").await.expect_err("cut");
            assert_eq!(cut.kind(), ErrorKind::Unavailable);
        });
        assert_eq!(kv.calls(), 4);

        let mut s1 = FaultSchedule::from_seed(99, 30, 20);
        let mut s2 = FaultSchedule::from_seed(99, 30, 20);
        for _ in 0..32 {
            assert_eq!(s1.next_action(), s2.next_action());
        }
    }
}
