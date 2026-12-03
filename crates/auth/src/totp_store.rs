//! TOTP replay guard with atomic per-subject step claims.
//!
//! [`TotpReplayStore`] is the port; [`InMemoryTotpReplayStore`] claims each
//! step with a single `compare_exchange` where 64-bit atomics exist.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
#[cfg(target_has_atomic = "64")]
use core::sync::atomic::{AtomicU64, Ordering};
use orion_crypto::{ct_eq, hmac_sha256};

use crate::error::AccessFailure;

/// Atomic TOTP step replay guard preventing concurrent TOCTOU reuse.
pub trait TotpReplayStore: Send + Sync {
 /// Claims `(subject_id, step)` atomically, returning `Err(AccessFailure::ReplayDetected)` if already used.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure::ReplayDetected`] if the step was already claimed.
    fn claim_step(&mut self, subject_id: &str, step: u64) -> Result<(), AccessFailure>;
}

/// In-memory [`TotpReplayStore`] with single-use backup code tracking.
///
/// Per-subject steps live in `AtomicU64` cells claimed with
/// `compare_exchange`, so each claim is a single atomic transition; the
/// caller holds `&mut` across subjects, which serializes distinct subjects.
/// Targets without 64-bit atomics keep a serial check-then-insert.
#[derive(Default)]
pub struct InMemoryTotpReplayStore {
    #[cfg(target_has_atomic = "64")]
    last_step: BTreeMap<String, AtomicU64>,
    #[cfg(not(target_has_atomic = "64"))]
    last_step: BTreeMap<String, u64>,
    backup_hashes: BTreeMap<String, Vec<[u8; 32]>>,
}

impl core::fmt::Debug for InMemoryTotpReplayStore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        #[cfg(target_has_atomic = "64")]
        let steps: BTreeMap<&str, u64> = self
            .last_step
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str(),
                    v.load(core::sync::atomic::Ordering::Relaxed),
                )
            })
            .collect();
        #[cfg(not(target_has_atomic = "64"))]
        let steps: BTreeMap<&str, u64> =
            self.last_step.iter().map(|(k, v)| (k.as_str(), *v)).collect();
        f.debug_struct("InMemoryTotpReplayStore")
            .field("last_step", &steps)
            .field("backup_hashes", &self.backup_hashes.len())
            .finish_non_exhaustive()
    }
}

impl Clone for InMemoryTotpReplayStore {
    fn clone(&self) -> Self {
        Self {
            #[cfg(target_has_atomic = "64")]
            last_step: self
                .last_step
                .iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        AtomicU64::new(v.load(core::sync::atomic::Ordering::Relaxed)),
                    )
                })
                .collect(),
            #[cfg(not(target_has_atomic = "64"))]
            last_step: self.last_step.clone(),
            backup_hashes: self.backup_hashes.clone(),
        }
    }
}

impl InMemoryTotpReplayStore {
 /// Registers single-use backup codes for `subject_id` (stored as HMAC-SHA256 digests).
    pub fn register_backup_codes(&mut self, subject_id: impl Into<String>, pepper: &[u8], codes: &[&str]) {
        let hashes = codes.iter().map(|c| hmac_sha256(pepper, c.as_bytes())).collect();
        self.backup_hashes.insert(subject_id.into(), hashes);
    }

 /// Consumes a single-use backup code for `subject_id` in constant time.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure::Unauthorized`] if no matching unused backup code exists.
    pub fn consume_backup_code(&mut self, subject_id: &str, pepper: &[u8], code: &str) -> Result<(), AccessFailure> {
        let Some(list) = self.backup_hashes.get_mut(subject_id) else {
            return Err(AccessFailure::Unauthorized);
        };
        let target = hmac_sha256(pepper, code.as_bytes());
        if let Some(pos) = list.iter().position(|h| ct_eq(h, &target)) {
            list.swap_remove(pos);
            Ok(())
        } else {
            Err(AccessFailure::Unauthorized)
        }
    }
}

impl TotpReplayStore for InMemoryTotpReplayStore {
    fn claim_step(&mut self, subject_id: &str, step: u64) -> Result<(), AccessFailure> {
        #[cfg(target_has_atomic = "64")]
        {
            match self.last_step.entry(subject_id.to_string()) {
                alloc::collections::btree_map::Entry::Occupied(slot) => {
                    let cell = slot.into_mut();
                    let mut prev = cell.load(Ordering::Acquire);
                    loop {
                        if step <= prev {
                            return Err(AccessFailure::ReplayDetected);
                        }
                        match cell.compare_exchange(
                            prev,
                            step,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        ) {
                            Ok(_) => return Ok(()),
                            Err(seen) => prev = seen,
                        }
                    }
                }
                alloc::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(AtomicU64::new(step));
                    Ok(())
                }
            }
        }
        #[cfg(not(target_has_atomic = "64"))]
        {
            if let Some(&prev) = self.last_step.get(subject_id)
                && step <= prev
            {
                return Err(AccessFailure::ReplayDetected);
            }
            self.last_step.insert(subject_id.to_string(), step);
            Ok(())
        }
    }
}
