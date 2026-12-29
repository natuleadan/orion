//! Deterministic pseudo-random choice stream, exact-replay mismatch checks,
//! defect fingerprinting, and compact `or1_` ASCII seed artifacts (`#![no_std]` + `alloc`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use super::Xoshiro256StarStar;

/// Operating behavior of a [`ChoiceStream`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StreamBehavior {
    /// Sample fresh values from the PRNG and append them to the internal log.
    Generate,
    /// Replay a candidate sequence, padding beyond its tail with zeros during minimization.
    Candidate,
    /// Replay an exact sequence, flagging any bound, EOF, or trailing-entry mismatch.
    Exact,
}

/// Recorded slice boundaries for a variable-length generated element.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SegmentMark {
    /// Slot holding the element count for this segment.
    pub count_index: usize,
    /// Inclusive first slot of the segment body.
    pub first_index: usize,
    /// Exclusive end slot of the segment body.
    pub limit_index: usize,
}

/// Divergence observed while replaying in [`StreamBehavior::Exact`] mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SequenceMismatch {
    /// Slot position where replay diverged.
    pub index: usize,
    /// Requested exclusive upper bound (`0` signals unconsumed trailing entries).
    pub bound: u64,
}

impl fmt::Display for SequenceMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sequence mismatch at index {} (bound {})", self.index, self.bound)
    }
}

impl core::error::Error for SequenceMismatch {}

/// Stable 64-bit defect fingerprint used to lock minimization onto one failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FailureTag(u64);

impl FailureTag {
    /// Computes a deterministic 64-bit fingerprint from `(suite, op, kind)`.
    #[must_use]
    pub fn new(suite: &str, op: &str, kind: &str) -> Self {
        let mut h = 0xcbf2_9ce4_8422_2325_u64;
        for part in [suite.as_bytes(), b"\0", op.as_bytes(), b"\0", kind.as_bytes()] {
            for &b in part {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
        }
        Self(h)
    }

    /// Returns the raw 64-bit fingerprint value.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Deterministic decision stream backing generators and minimizers.
#[derive(Debug, Clone)]
pub struct ChoiceStream {
    behavior: StreamBehavior,
    prng: Xoshiro256StarStar,
    recorded: Vec<u64>,
    offset: usize,
    segments: Vec<SegmentMark>,
    budget: usize,
    discarded: bool,
    mismatch: Option<SequenceMismatch>,
}

impl ChoiceStream {
    /// Creates a generator stream seeded from `seed`.
    #[must_use]
    pub fn from_seed(seed: u64) -> Self {
        Self {
            behavior: StreamBehavior::Generate,
            prng: Xoshiro256StarStar::from_seed(seed),
            recorded: Vec::new(),
            offset: 0,
            segments: Vec::new(),
            budget: 16_384,
            discarded: false,
            mismatch: None,
        }
    }

    /// Creates a zero-padded candidate stream starting from an empty sequence.
    #[must_use]
    pub fn from_zeros() -> Self {
        Self::from_candidate(Vec::new())
    }

    /// Creates a candidate replay stream that yields zeros past the end of `values`.
    #[must_use]
    pub fn from_candidate(values: Vec<u64>) -> Self {
        Self {
            behavior: StreamBehavior::Candidate,
            prng: Xoshiro256StarStar::from_seed(0),
            recorded: values,
            offset: 0,
            segments: Vec::new(),
            budget: 16_384,
            discarded: false,
            mismatch: None,
        }
    }

    /// Creates an exact replay stream that records [`SequenceMismatch`] on any deviation.
    #[must_use]
    pub fn from_exact(values: Vec<u64>) -> Self {
        Self {
            behavior: StreamBehavior::Exact,
            prng: Xoshiro256StarStar::from_seed(0),
            recorded: values,
            offset: 0,
            segments: Vec::new(),
            budget: 16_384,
            discarded: false,
            mismatch: None,
        }
    }

    /// Sets the maximum number of decisions allowed before discarding the run.
    pub const fn with_budget(&mut self, limit: usize) {
        self.budget = limit;
    }

    /// Draws an integer in `0..bound` (`bound <= 1` returns `0`).
    pub fn pick(&mut self, bound: u64) -> u64 {
        if bound <= 1 {
            return 0;
        }
        if self.offset >= self.budget {
            self.discarded = true;
            return 0;
        }
        match self.behavior {
            StreamBehavior::Generate => {
                let val = self.prng.next_u64() % bound;
                self.recorded.push(val);
                self.offset += 1;
                val
            }
            StreamBehavior::Candidate => {
                let val = self.recorded.get(self.offset).copied().unwrap_or(0) % bound;
                self.offset += 1;
                val
            }
            StreamBehavior::Exact => {
                let index = self.offset;
                self.offset += 1;
                match self.recorded.get(index).copied() {
                    Some(v) if v < bound => v,
                    _ => {
                        if self.mismatch.is_none() {
                            self.mismatch = Some(SequenceMismatch { index, bound });
                        }
                        self.discarded = true;
                        0
                    }
                }
            }
        }
    }

    /// Draws an unsigned integer within `lo..=hi`.
    pub fn uint_in(&mut self, lo: u64, hi: u64) -> u64 {
        if hi <= lo {
            return lo;
        }
        let span = hi - lo;
        if span == u64::MAX {
            return self.pick(u64::MAX);
        }
        lo.saturating_add(self.pick(span + 1))
    }

    /// Draws a signed integer within `lo..=hi`.
    pub fn int_in(&mut self, lo: i64, hi: i64) -> i64 {
        if hi <= lo {
            return lo;
        }
        let span = hi.abs_diff(lo);
        let offset = if span == u64::MAX {
            self.pick(u64::MAX)
        } else {
            self.pick(span + 1)
        };
        let wide = i128::from(lo) + i128::from(offset);
        i64::try_from(wide).unwrap_or(hi)
    }

    /// Produces an arbitrary byte buffer up to `max_len` bytes and logs its segment.
    pub fn bytes(&mut self, max_len: usize) -> Vec<u8> {
        let count_index = self.offset;
        let len_u64 = self.pick(u64::try_from(max_len).unwrap_or(u64::MAX).saturating_add(1));
        let remaining_cap = self.budget.saturating_sub(self.offset);
        let len = usize::try_from(len_u64).unwrap_or(0).min(max_len);
        let first_index = self.offset;
        let mut out = Vec::with_capacity(len.min(remaining_cap));
        for _ in 0..len {
            if self.discarded {
                break;
            }
            let b = u8::try_from(self.pick(256)).unwrap_or(0);
            out.push(b);
        }
        self.record_segment(count_index, first_index, self.offset);
        out
    }

    /// Logs a segment boundary so minimization can excise whole sub-structures at once.
    pub fn record_segment(&mut self, count_index: usize, first_index: usize, limit_index: usize) {
        if first_index <= limit_index {
            self.segments.push(SegmentMark {
                count_index,
                first_index,
                limit_index,
            });
        }
    }

    /// Marks the active candidate as discarded due to an unmet precondition.
    pub const fn discard(&mut self) {
        self.discarded = true;
    }

    /// Returns `true` if the active run was discarded.
    #[must_use]
    pub const fn was_discarded(&self) -> bool {
        self.discarded
    }

    /// Confirms that an [`StreamBehavior::Exact`] replay consumed every entry cleanly.
    ///
    /// # Errors
    ///
    /// Returns [`SequenceMismatch`] on bound violation, premature EOF, or trailing entries.
    pub fn verify_consumed(&self) -> Result<(), SequenceMismatch> {
        if let Some(m) = self.mismatch {
            return Err(m);
        }
        if self.behavior == StreamBehavior::Exact && self.offset != self.recorded.len() {
            return Err(SequenceMismatch {
                index: self.offset,
                bound: 0,
            });
        }
        Ok(())
    }

    /// Returns the recorded decision sequence.
    #[must_use]
    pub fn recorded(&self) -> &[u64] {
        &self.recorded
    }

    /// Returns all logged structural segments.
    #[must_use]
    pub fn segments(&self) -> &[SegmentMark] {
        &self.segments
    }

    /// Returns the current read/write offset in the stream.
    #[must_use]
    pub const fn offset(&self) -> usize {
        self.offset
    }
}

/// Error returned when decoding an `or1_` [`SeedArtifact`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SeedArtifactError {
    /// Missing `or1_` prefix or structural separators.
    InvalidFormat,
    /// Invalid hexadecimal digit or odd hex payload length.
    InvalidHex,
    /// Truncated or overflowing 64-bit varint entry.
    InvalidVarint,
}

impl fmt::Display for SeedArtifactError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFormat => f.write_str("invalid seed artifact format"),
            Self::InvalidHex => f.write_str("invalid hex in seed artifact"),
            Self::InvalidVarint => f.write_str("invalid varint in seed artifact"),
        }
    }
}

impl core::error::Error for SeedArtifactError {}

/// Portable ASCII counterexample artifact (`or1_<suite>_<seed_hex>_<varint_hex>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedArtifact {
    /// Suite identifier (alphanumeric / `-` / `.`).
    pub suite: String,
    /// Base PRNG seed for the run.
    pub seed: u64,
    /// Serialized decision sequence.
    pub sequence: Vec<u64>,
}

impl SeedArtifact {
    /// Encodes `(suite, seed, sequence)` as a compact ASCII `or1_` string.
    #[must_use]
    pub fn encode(suite: &str, seed: u64, sequence: &[u64]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let clean_suite: String = if suite.is_empty() {
            String::from("default")
        } else {
            suite
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '.') { c } else { '-' })
                .collect()
        };
        let mut varints = Vec::with_capacity(sequence.len() * 2);
        for &d in sequence {
            let mut v = d;
            while v >= 0x80 {
                varints.push(u8::try_from(v & 0x7f).unwrap_or(0) | 0x80);
                v >>= 7;
            }
            varints.push(u8::try_from(v).unwrap_or(0));
        }
        let mut hex = String::with_capacity(varints.len() * 2);
        for b in varints {
            hex.push(char::from(HEX[usize::from(b >> 4)]));
            hex.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
        format!("or1_{clean_suite}_{seed:016x}_{hex}")
    }

    /// Decodes an `or1_` artifact string back into its suite, seed, and sequence.
    ///
    /// # Errors
    ///
    /// Returns [`SeedArtifactError`] on invalid prefix, malformed hex, or overflowing varint.
    pub fn decode(artifact: &str) -> Result<Self, SeedArtifactError> {
        let rest = artifact
            .strip_prefix("or1_")
            .ok_or(SeedArtifactError::InvalidFormat)?;
        let mut parts = rest.splitn(3, '_');
        let suite = parts
            .next()
            .filter(|s| !s.is_empty())
            .ok_or(SeedArtifactError::InvalidFormat)?;
        let seed_hex = parts.next().ok_or(SeedArtifactError::InvalidFormat)?;
        let payload_hex = parts.next().ok_or(SeedArtifactError::InvalidFormat)?;
        let seed = u64::from_str_radix(seed_hex, 16).map_err(|_e| SeedArtifactError::InvalidHex)?;
        if !payload_hex.len().is_multiple_of(2) {
            return Err(SeedArtifactError::InvalidHex);
        }
        let mut bytes = Vec::with_capacity(payload_hex.len() / 2);
        for pair in payload_hex.as_bytes().as_chunks::<2>().0 {
            let h = hex_val(pair[0]).ok_or(SeedArtifactError::InvalidHex)?;
            let l = hex_val(pair[1]).ok_or(SeedArtifactError::InvalidHex)?;
            bytes.push((h << 4) | l);
        }
        let mut sequence = Vec::new();
        let mut pos = 0_usize;
        while pos < bytes.len() {
            let mut val = 0_u64;
            let mut shift = 0_u32;
            loop {
                let &b = bytes.get(pos).ok_or(SeedArtifactError::InvalidVarint)?;
                pos += 1;
                if shift >= 64 || (shift == 63 && b > 1) {
                    return Err(SeedArtifactError::InvalidVarint);
                }
                val |= u64::from(b & 0x7f) << shift;
                if (b & 0x80) == 0 {
                    break;
                }
                shift += 7;
            }
            sequence.push(val);
        }
        Ok(Self {
            suite: String::from(suite),
            seed,
            sequence,
        })
    }
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn choice_stream_exact_replay_and_artifact_round_trip() {
        let mut s = ChoiceStream::from_seed(42);
        let a = s.uint_in(10, 50);
        let b = s.int_in(-20, 20);
        let raw = s.bytes(8);
        assert_eq!(s.pick(1), 0);

        let encoded = SeedArtifact::encode("codec.cbor", 42, s.recorded());
        assert!(encoded.starts_with("or1_codec.cbor_"));
        let decoded = SeedArtifact::decode(&encoded).expect("decode");
        assert_eq!(decoded.seed, 42);
        assert_eq!(decoded.sequence, s.recorded());

        let mut replay = ChoiceStream::from_exact(decoded.sequence);
        assert_eq!(replay.uint_in(10, 50), a);
        assert_eq!(replay.int_in(-20, 20), b);
        assert_eq!(replay.bytes(8), raw);
        assert_eq!(replay.verify_consumed(), Ok(()));

        let mut extra = ChoiceStream::from_exact(alloc::vec![0, 1]);
        assert_eq!(extra.pick(2), 0);
        assert!(extra.verify_consumed().is_err());
        assert!(SeedArtifact::decode("bad_token").is_err());
        assert_eq!(
            SeedArtifact::decode("or1_s_0000000000000001_ffffffffffffffffff02"),
            Err(SeedArtifactError::InvalidVarint)
        );
        assert!(SeedArtifact::decode(&SeedArtifact::encode("", 1, &[5])).is_ok());
    }
}
