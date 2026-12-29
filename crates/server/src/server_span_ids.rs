//! Entropy-backed trace/span ID minting and W3C Trace Context Level 2 flags.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// W3C trace flag bit `0x01` indicating the trace is sampled.
pub const TRACE_FLAG_SAMPLED: u8 = 0x01;

/// W3C Trace Context Level 2 flag bit `0x02` indicating the low 56 bits of the
/// trace ID were generated uniformly at random.
pub const TRACE_FLAG_RANDOM: u8 = 0x02;

/// Pluggable entropy source for minting trace and span identifiers.
pub trait TraceIdEntropy: Send + Sync {
    /// Fills `out` with unpredictable random bytes.
    fn fill_bytes(&self, out: &mut [u8]);
}

/// Default process-local entropy source backed by OS-seeded `RandomState` `SipHash`
/// keys mixed with monotonic sequence counters and wall-clock nanoseconds.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemTraceEntropy;

static ENTROPY_SEQ: AtomicU64 = AtomicU64::new(1);

impl TraceIdEntropy for SystemTraceEntropy {
    fn fill_bytes(&self, out: &mut [u8]) {
        let mut pos = 0_usize;
        while pos < out.len() {
            let state = RandomState::new();
            let mut hasher = state.build_hasher();
            hasher.write_u64(ENTROPY_SEQ.fetch_add(1, Ordering::Relaxed));
            hasher.write_u64(unix_nano_now());
            hasher.write_u32(std::process::id());
            let word = hasher.finish().to_le_bytes();
            let take = (out.len() - pos).min(word.len());
            out[pos..pos + take].copy_from_slice(&word[..take]);
            pos += take;
        }
    }
}

/// Mints a non-zero 16-byte W3C trace ID from `entropy`.
///
/// Retries up to 8 times if the source yields all zeros, falling back to a
/// non-zero sentinel byte so an invalid all-zero trace ID is never produced.
#[must_use]
pub fn mint_trace_id(entropy: &dyn TraceIdEntropy) -> [u8; 16] {
    let mut id = [0_u8; 16];
    for _ in 0..8 {
        entropy.fill_bytes(&mut id);
        if id != [0_u8; 16] {
            return id;
        }
    }
    id[15] = 1;
    id
}

/// Mints a non-zero 8-byte W3C span ID from `entropy`.
#[must_use]
pub fn mint_span_id(entropy: &dyn TraceIdEntropy) -> [u8; 8] {
    let mut id = [0_u8; 8];
    for _ in 0..8 {
        entropy.fill_bytes(&mut id);
        if id != [0_u8; 8] {
            return id;
        }
    }
    id[7] = 1;
    id
}

/// Returns the current wall-clock timestamp in unix nanoseconds.
#[must_use]
pub(crate) fn unix_nano_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::{SystemTraceEntropy, TraceIdEntropy, mint_span_id, mint_trace_id};

    struct ZeroEntropy;
    impl TraceIdEntropy for ZeroEntropy {
        fn fill_bytes(&self, out: &mut [u8]) {
            out.fill(0);
        }
    }

    #[test]
    fn never_mints_all_zero_ids_even_with_degenerate_entropy() {
        let tid = mint_trace_id(&ZeroEntropy);
        let sid = mint_span_id(&ZeroEntropy);
        assert_ne!(tid, [0_u8; 16]);
        assert_ne!(sid, [0_u8; 8]);

        let a = mint_trace_id(&SystemTraceEntropy);
        let b = mint_trace_id(&SystemTraceEntropy);
        assert_ne!(a, [0_u8; 16]);
        assert_ne!(a, b);
    }
}
