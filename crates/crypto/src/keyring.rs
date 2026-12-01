//! Time-bounded key rotation with zeroizing secret storage.
//!
//! This is deliberately distinct from [`AeadCipher::previous_keys`](crate::AeadCipher):
//! envelope key ids identify versions, while this ring gives each rotated id a
//! caller-supplied grace deadline in Unix milliseconds.

use alloc::vec::Vec;
use core::fmt;

use crate::ct::SecretBytes;

/// Failures from key registration, activation and lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyRingError {
    /// No entry exists for the requested key id.
    UnknownKey {
        /// Key id that was requested.
        key_id: u32,
    },
    /// The key existed but its grace deadline has passed.
    Expired {
        /// Key id that was requested.
        key_id: u32,
        /// Unix millisecond deadline supplied at registration.
        grace_until_ms: i64,
    },
    /// The key id is already registered.
    DuplicateKey {
        /// Key id that was offered twice.
        key_id: u32,
    },
}

impl fmt::Display for KeyRingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownKey { key_id } => write!(f, "unknown key id {key_id}"),
            Self::Expired {
                key_id,
                grace_until_ms,
            } => write!(f, "key id {key_id} expired at {grace_until_ms}"),
            Self::DuplicateKey { key_id } => write!(f, "duplicate key id {key_id}"),
        }
    }
}

impl core::error::Error for KeyRingError {}

/// A rotating ring of fixed-size secrets with per-key grace deadlines.
///
/// # Examples
///
/// ```
/// use orion_crypto::{KeyRing, KeyRingError};
///
/// let mut ring = KeyRing::new(1, [1_u8; 32]);
/// if let Ok(()) = ring.insert(2, [2_u8; 32], 1_000) {
///     if let Ok(()) = ring.activate(2, 500) {
///         assert_eq!(ring.active_id(), 2);
///     }
/// }
/// assert!(ring.resolve(2, 50_000).is_ok(), "active keys never expire");
/// ```
#[derive(Debug, Clone)]
pub struct KeyRing<const N: usize> {
    entries: Vec<(u32, SecretBytes<N>, i64)>,
    active_id: u32,
}

impl<const N: usize> KeyRing<N> {
    /// Creates a ring whose only key `active_id` never expires.
    #[must_use]
    pub fn new(active_id: u32, key: [u8; N]) -> Self {
        Self {
            entries: alloc::vec![(active_id, SecretBytes::new(key), i64::MAX)],
            active_id,
        }
    }

    /// Registers `key_id` with a grace deadline; the active key stays unlimited.
    ///
    /// # Errors
    ///
    /// Returns [`KeyRingError::DuplicateKey`] when `key_id` is already present.
    pub fn insert(
        &mut self,
        key_id: u32,
        key: [u8; N],
        grace_until_ms: i64,
    ) -> Result<(), KeyRingError> {
        if self.entries.iter().any(|(id, _, _)| *id == key_id) {
            return Err(KeyRingError::DuplicateKey { key_id });
        }
        self.entries
            .push((key_id, SecretBytes::new(key), grace_until_ms));
        Ok(())
    }

    /// Promotes an unexpired key to active, removing its grace deadline.
    ///
    /// # Errors
    ///
    /// Returns [`KeyRingError::UnknownKey`] or [`KeyRingError::Expired`].
    pub fn activate(&mut self, key_id: u32, now_ms: i64) -> Result<(), KeyRingError> {
        let entry = self
            .entries
            .iter_mut()
            .find(|(id, _, _)| *id == key_id)
            .ok_or(KeyRingError::UnknownKey { key_id })?;
        if now_ms > entry.2 {
            return Err(KeyRingError::Expired {
                key_id,
                grace_until_ms: entry.2,
            });
        }
        entry.2 = i64::MAX;
        self.active_id = key_id;
        Ok(())
    }

    /// Returns the active key id.
    #[must_use]
    pub const fn active_id(&self) -> u32 {
        self.active_id
    }

    /// Resolves `key_id` at `now_ms`, rejecting keys past their grace deadline.
    ///
    /// # Errors
    ///
    /// Returns [`KeyRingError::UnknownKey`] or [`KeyRingError::Expired`].
    pub fn resolve(
        &self,
        key_id: u32,
        now_ms: i64,
    ) -> Result<&SecretBytes<N>, KeyRingError> {
        let entry = self
            .entries
            .iter()
            .find(|(id, _, _)| *id == key_id)
            .ok_or(KeyRingError::UnknownKey { key_id })?;
        if now_ms > entry.2 {
            return Err(KeyRingError::Expired {
                key_id,
                grace_until_ms: entry.2,
            });
        }
        Ok(&entry.1)
    }

    /// Returns the number of registered keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no keys are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grace_window_expires_previous_keys_but_not_the_active_one() {
        let mut ring = KeyRing::new(1, [1_u8; 32]);
        assert_eq!(ring.insert(2, [2_u8; 32], 1_000), Ok(()));
        assert_eq!(ring.activate(2, 500), Ok(()));
        assert_eq!(ring.active_id(), 2);
        assert_eq!(ring.resolve(1, 1_000).map(|_| ()), Ok(()));
        assert_eq!(
            ring.resolve(2, 50_000).map(|_| ()),
            Ok(()),
            "activation clears the grace deadline"
        );
        assert_eq!(ring.insert(3, [3_u8; 32], 1_000), Ok(()));
        assert_eq!(ring.resolve(3, 1_000).map(|_| ()), Ok(()));
        assert_eq!(
            ring.resolve(3, 1_001).map(|_| ()),
            Err(KeyRingError::Expired {
                key_id: 3,
                grace_until_ms: 1_000
            })
        );
    }

    #[test]
    fn duplicate_and_unknown_ids_are_rejected() {
        let mut ring = KeyRing::new(1, [1_u8; 32]);
        assert_eq!(
            ring.insert(1, [9_u8; 32], 10),
            Err(KeyRingError::DuplicateKey { key_id: 1 })
        );
        assert_eq!(
            ring.resolve(9, 0).map(|_| ()),
            Err(KeyRingError::UnknownKey { key_id: 9 })
        );
        assert_eq!(
            ring.activate(9, 0),
            Err(KeyRingError::UnknownKey { key_id: 9 })
        );
    }

    #[test]
    fn activation_after_grace_is_rejected() {
        let mut ring = KeyRing::new(1, [1_u8; 32]);
        assert_eq!(ring.insert(2, [2_u8; 32], 100), Ok(()));
        assert_eq!(
            ring.activate(2, 101),
            Err(KeyRingError::Expired {
                key_id: 2,
                grace_until_ms: 100
            })
        );
    }
}
