//! Fixed-width `u64` limits, pagination, and quota types.
//!
//! All sizes, offsets, and counts in contracts use `u64` instead of `usize`
//! to prevent 4 GiB truncation across 32-bit and 64-bit targets.

use crate::error::{DomainError, ErrorKind};

/// Hard upper bound in bytes using fixed-width `u64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MaxBytes(u64);

impl MaxBytes {
 /// Creates a new byte limit.
    pub const fn new(bytes: u64) -> Self {
        Self(bytes)
    }

 /// Returns the configured limit in bytes.
    pub const fn get(self) -> u64 {
        self.0
    }

 /// Returns `true` if `len` strictly exceeds this limit.
    pub const fn is_exceeded(self, len: u64) -> bool {
        len > self.0
    }

 /// Validates that `len` does not exceed this limit.
 ///
 /// # Errors
 ///
 /// Returns [`ErrorKind::InvalidInput`] if `len > self.get`.
    pub fn check(self, len: u64) -> Result<(), DomainError> {
        if self.is_exceeded(len) {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "LIMIT_MAX_BYTES_EXCEEDED",
                "payload length exceeds maximum allowed bytes",
            ));
        }
        Ok(())
    }
}

/// Fixed-width `u64` stream or buffer offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Offset64(u64);

impl Offset64 {
 /// Zero offset.
    pub const ZERO: Self = Self(0);

 /// Creates an offset from a `u64`.
    pub const fn new(offset: u64) -> Self {
        Self(offset)
    }

 /// Returns the raw `u64` offset.
    pub const fn get(self) -> u64 {
        self.0
    }

 /// Advances the offset with overflow protection.
 ///
 /// # Errors
 ///
 /// Returns [`ErrorKind::InvalidInput`] on `u64` overflow.
    pub fn checked_advance(self, delta: u64) -> Result<Self, DomainError> {
        self.0.checked_add(delta).map(Self).ok_or_else(|| {
            DomainError::new(
                ErrorKind::InvalidInput,
                "OFFSET_OVERFLOW",
                "u64 offset overflow",
            )
        })
    }
}

/// Keyset pagination position: rows strictly after
/// `(created_at, id)` in ascending lexicographic order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct KeysetCursor {
    /// Row creation timestamp (unix seconds or milliseconds, matching
    /// the `created_at` column's stored scale).
    pub created_at: u64,
    /// Row identifier, the deterministic tiebreaker.
    pub id: u64,
}

impl KeysetCursor {
    /// Creates a keyset position from its two components.
    #[must_use]
    pub const fn new(created_at: u64, id: u64) -> Self {
        Self { created_at, id }
    }
}

/// Fixed-width `u64` pagination request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PageRequest {
    offset: u64,
    limit: u64,
}

/// Maximum accepted pagination offset across tiers.
pub const MAX_OFFSET: u64 = 100_000;

impl PageRequest {
 /// Default maximum page size enforced when validating unbounded requests.
    pub const DEFAULT_MAX_LIMIT: u64 = 1_000;

 /// Creates a validated [`PageRequest`].
 ///
 /// # Errors
 ///
 /// Returns [`ErrorKind::InvalidInput`] if `limit == 0` or `limit > max_limit`.
    pub fn new(offset: u64, limit: u64, max_limit: u64) -> Result<Self, DomainError> {
        if limit == 0 || limit > max_limit {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "PAGE_LIMIT_INVALID",
                "page limit must be between 1 and max_limit",
            ));
        }
        Ok(Self { offset, limit })
    }

 /// Returns the zero-based item offset.
    pub const fn offset(self) -> u64 {
        self.offset
    }

 /// Returns the maximum number of items requested.
    pub const fn limit(self) -> u64 {
        self.limit
    }
}

/// Fixed-width `u64` byte quota tracker with saturation protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ByteQuota {
    used: u64,
    limit: u64,
}

impl ByteQuota {
 /// Creates a new quota with `0` bytes consumed.
    pub const fn new(limit: u64) -> Self {
        Self { used: 0, limit }
    }

 /// Returns the total quota limit.
    pub const fn limit(self) -> u64 {
        self.limit
    }

 /// Returns the bytes consumed so far.
    pub const fn used(self) -> u64 {
        self.used
    }

 /// Returns the remaining bytes available.
    pub const fn remaining(self) -> u64 {
        self.limit.saturating_sub(self.used)
    }

 /// Attempts to consume `amount` bytes from the quota.
 ///
 /// # Errors
 ///
 /// Returns [`ErrorKind::RateLimited`] if `used + amount` overflows or exceeds `limit`.
    pub fn try_consume(&mut self, amount: u64) -> Result<(), DomainError> {
        let next = self.used.checked_add(amount).ok_or_else(|| {
            DomainError::new(
                ErrorKind::RateLimited,
                "QUOTA_OVERFLOW",
                "byte quota arithmetic overflow",
            )
        })?;
        if next > self.limit {
            return Err(DomainError::new(
                ErrorKind::RateLimited,
                "QUOTA_EXCEEDED",
                "byte quota exceeded",
            ));
        }
        self.used = next;
        Ok(())
    }
}
