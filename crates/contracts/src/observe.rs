//! Cardinality-safe observability helpers closing residual gaps.
//!
//! Sharded RED counters, unmatched-route accounting, deterministic sampling,
//! trace context parsing, and a cooperative single-handler guard.

use crate::context::PortableAtomicU64;
use crate::metrics::{RedSnapshot, StatusClass};

/// Number of RED shards bounding contention on hot paths.
pub const RED_SHARDS: usize = 8;

/// Sharded rate, error, and duration counters.
#[derive(Debug)]
pub struct ShardedRedMetrics {
    s0: crate::metrics::RedMetrics,
    s1: crate::metrics::RedMetrics,
    s2: crate::metrics::RedMetrics,
    s3: crate::metrics::RedMetrics,
    s4: crate::metrics::RedMetrics,
    s5: crate::metrics::RedMetrics,
    s6: crate::metrics::RedMetrics,
    s7: crate::metrics::RedMetrics,
}

impl ShardedRedMetrics {
    /// Creates a fresh sharded counter set.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            s0: crate::metrics::RedMetrics::new(),
            s1: crate::metrics::RedMetrics::new(),
            s2: crate::metrics::RedMetrics::new(),
            s3: crate::metrics::RedMetrics::new(),
            s4: crate::metrics::RedMetrics::new(),
            s5: crate::metrics::RedMetrics::new(),
            s6: crate::metrics::RedMetrics::new(),
            s7: crate::metrics::RedMetrics::new(),
        }
    }

    /// Records one observation on `shard` and returns its status class.
    pub fn record_on(&self, shard: usize, status: u16, duration_ms: u64) -> StatusClass {
        match shard % RED_SHARDS {
            0 => self.s0.record(status, duration_ms),
            1 => self.s1.record(status, duration_ms),
            2 => self.s2.record(status, duration_ms),
            3 => self.s3.record(status, duration_ms),
            4 => self.s4.record(status, duration_ms),
            5 => self.s5.record(status, duration_ms),
            6 => self.s6.record(status, duration_ms),
            _ => self.s7.record(status, duration_ms),
        }
    }

    /// Returns the summed snapshot across all shards.
    #[must_use]
    pub fn snapshot_total(&self) -> RedSnapshot {
        let mut requests = 0_u64;
        let mut errors = 0_u64;
        let mut duration_ms = 0_u64;
        for snap in [
            self.s0.snapshot(),
            self.s1.snapshot(),
            self.s2.snapshot(),
            self.s3.snapshot(),
            self.s4.snapshot(),
            self.s5.snapshot(),
            self.s6.snapshot(),
            self.s7.snapshot(),
        ] {
            requests = requests.saturating_add(snap.requests);
            errors = errors.saturating_add(snap.errors);
            duration_ms = duration_ms.saturating_add(snap.duration_ms);
        }
        RedSnapshot {
            requests,
            errors,
            duration_ms,
        }
    }
}

impl Default for ShardedRedMetrics {
    fn default() -> Self {
        Self::new()
    }
}

/// Stable metric name for requests matching no route.
pub const UNMATCHED_TOTAL: &str = "orion_unmatched_total";

/// Monotonic counter of requests matching no route.
#[derive(Debug)]
pub struct UnmatchedCounter {
    total: PortableAtomicU64,
}

impl UnmatchedCounter {
    /// Creates a fresh counter.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            total: PortableAtomicU64::new(0),
        }
    }

    /// Records one unmatched request and returns the new total.
    pub fn record(&self) -> u64 {
        self.total.fetch_add(1).saturating_add(1)
    }

    /// Returns the current total without mutating it.
    pub fn snapshot(&self) -> u64 {
        self.total.load()
    }
}

impl Default for UnmatchedCounter {
    fn default() -> Self {
        Self::new()
    }
}

/// Deterministic sampling rate in parts per million.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SampleRate {
    parts_per_million: u32,
}

impl SampleRate {
    /// Maximum parts per million (samples everything).
    pub const MAX: u32 = 1_000_000;

    /// Creates a sampling rate, rejecting values above one million.
    #[must_use]
    pub const fn new(parts_per_million: u32) -> Option<Self> {
        if parts_per_million > Self::MAX {
            return None;
        }
        Some(Self { parts_per_million })
    }

    /// Returns the configured parts per million.
    #[must_use]
    pub const fn parts_per_million(self) -> u32 {
        self.parts_per_million
    }

    /// Returns whether `id` is sampled under this rate.
    #[must_use]
    pub fn should_sample(self, id: u64) -> bool {
        (id % u64::from(Self::MAX)) < u64::from(self.parts_per_million)
    }
}

/// Distributed trace context carried across service boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TraceContext {
    /// Sixteen-byte trace identifier.
    pub trace_id: [u8; 16],
    /// Eight-byte span identifier.
    pub span_id: [u8; 8],
}

impl TraceContext {
    /// Parses a `traceparent` header (`version-trace-span-flags`).
    #[must_use]
    pub fn parse_traceparent(header: &str) -> Option<Self> {
        let mut parts = header.split('-');
        let version = parts.next()?;
        let trace_hex = parts.next()?;
        let span_hex = parts.next()?;
        let flags = parts.next()?;
        if parts.next().is_some() {
            return None;
        }
        if version.len() != 2 || trace_hex.len() != 32 || span_hex.len() != 16 || flags.len() != 2 {
            return None;
        }
        if version == "ff"
            || !trace_hex.bytes().all(|b| b.is_ascii_hexdigit())
            || !span_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return None;
        }
        let mut trace_id = [0_u8; 16];
        for (i, chunk) in trace_hex.as_bytes().chunks(2).enumerate() {
            trace_id[i] = hex_byte(chunk[0], chunk[1])?;
        }
        let mut span_id = [0_u8; 8];
        for (i, chunk) in span_hex.as_bytes().chunks(2).enumerate() {
            span_id[i] = hex_byte(chunk[0], chunk[1])?;
        }
        if trace_id == [0_u8; 16] || span_id == [0_u8; 8] {
            return None;
        }
        Some(Self { trace_id, span_id })
    }
}

fn hex_byte(high: u8, low: u8) -> Option<u8> {
    let h = hex_val(high)?;
    let l = hex_val(low)?;
    Some((h << 4) | l)
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Cooperative guard ensuring a single handler owns a resource.
#[derive(Debug)]
pub struct SingleHandleGuard {
    held: PortableAtomicU64,
}

impl SingleHandleGuard {
    /// Creates a free guard.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            held: PortableAtomicU64::new(0),
        }
    }

    /// Acquires the guard, returning `false` when already held.
    pub fn try_acquire(&self) -> bool {
        self.held.compare_exchange(0, 1)
    }

    /// Releases the guard.
    pub fn is_held(&self) -> bool {
        self.held.load() != 0
    }

    /// Releases the guard.
    pub fn release(&self) {
        self.held.store(0);
    }
}

impl Default for SingleHandleGuard {
    fn default() -> Self {
        Self::new()
    }
}
