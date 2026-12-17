//! Pluggable scanning for JSON string bodies.
//!
//! The parser only needs one question answered repeatedly: where is the next
//! byte that cannot appear raw inside a string (closing quote, escape, or a
//! control byte below `0x20`)? [`StringScanner`] is that port. The default
//! implementation works eight bytes at a time with plain `u64` arithmetic
//! (SWAR: lanes inside one register, no processor-specific instructions), so
//! it stays portable to `no_std` targets; an accelerated scanner (for
//! example a SIMD-backed one from an external crate) can be plugged into
//! [`crate::json::parse_json_with_scanner`] without touching the parser.

/// Finds the next byte that terminates or escapes a raw JSON string segment.
pub trait StringScanner: Send + Sync {
    /// Returns the absolute index in `bytes` of the first special byte at or
    /// after `start` (quote, backslash, or control `< 0x20`), or `None`.
    fn find_string_special(&self, bytes: &[u8], start: usize) -> Option<usize>;
}

/// Byte-wise reference scanner; the portable fallback for tiny targets.
#[derive(Debug, Clone, Copy, Default)]
pub struct ScalarStringScanner;

impl StringScanner for ScalarStringScanner {
    fn find_string_special(&self, bytes: &[u8], start: usize) -> Option<usize> {
        bytes
            .get(start..)?
            .iter()
            .position(|&byte| is_special(byte))
            .map(|relative| start + relative)
    }
}

/// Word-at-a-time scanner: eight bytes per step via `u64` lane arithmetic.
///
/// # Examples
///
/// ```
/// use orion_codec::json_scan::{StringScanner, SwarStringScanner};
///
/// let scanner = SwarStringScanner;
/// let bytes = b"plain \"quoted\" tail";
/// assert_eq!(scanner.find_string_special(bytes, 0), Some(6));
/// assert_eq!(scanner.find_string_special(bytes, 7), Some(13));
/// assert_eq!(scanner.find_string_special(bytes, 15), None);
/// ```
#[derive(Debug, Clone, Copy, Default)]
pub struct SwarStringScanner;

const LANES: u64 = 0x0101_0101_0101_0101;
const TOP_BITS: u64 = 0xE0E0_E0E0_E0E0_E0E0;

fn is_special(byte: u8) -> bool {
    byte == b'"' || byte == b'\\' || byte < 0x20
}

/// Returns a `0x01` bit per lane whose byte equals `target` (exact fold).
fn equal_lane_mask(word: u64, target: u8) -> u64 {
    let mut folded = word ^ u64::from(target).wrapping_mul(LANES);
    folded |= folded >> 4;
    folded |= folded >> 2;
    folded |= folded >> 1;
    !folded & LANES
}

/// Returns a `0x01` bit per lane whose byte is a control byte (`< 0x20`).
fn control_lane_mask(word: u64) -> u64 {
    let mut folded = word & TOP_BITS;
    folded |= folded >> 4;
    folded |= folded >> 2;
    folded |= folded >> 1;
    !folded & LANES
}

impl StringScanner for SwarStringScanner {
    fn find_string_special(&self, bytes: &[u8], start: usize) -> Option<usize> {
        let rest = bytes.get(start..)?;
        let (chunks, _remainder) = rest.as_chunks::<8>();
        let mut offset = start;
        for chunk in chunks {
            let word = u64::from_le_bytes(*chunk);
            let special = equal_lane_mask(word, b'"') | equal_lane_mask(word, b'\\') | control_lane_mask(word);
            if special != 0 {
                let lane = usize::try_from(special.trailing_zeros() / 8).unwrap_or(0);
                return Some(offset + lane);
            }
            offset += 8;
        }
        ScalarStringScanner.find_string_special(bytes, offset)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::{ScalarStringScanner, StringScanner, SwarStringScanner};

    fn oracle(bytes: &[u8], start: usize) -> Option<usize> {
        ScalarStringScanner.find_string_special(bytes, start)
    }

    #[test]
    fn swar_matches_oracle_at_every_word_boundary() {
        let mut samples: Vec<Vec<u8>> = Vec::new();
        for len in 0..40usize {
            samples.push(vec![b'a'; len]);
            if len > 0 {
                for special in [b'"', b'\\', 0x00, 0x1f] {
                    let mut marked = vec![b'a'; len];
                    marked[len - 1] = special;
                    samples.push(marked);
                    let mut head = vec![b'a'; len];
                    head[0] = special;
                    samples.push(head);
                }
            }
        }
        // Fill bytes differing from a target by exactly one bit stress the
        // lane folds (quote 0x22 vs '#' 0x23, backslash 0x5C vs ']' 0x5D,
        // control boundary 0x1F vs space 0x20, and 0x01 next to zero lanes).
        for fill in [0x23u8, 0x5d, 0x20, 0x01] {
            for len in [1usize, 7, 8, 9, 17] {
                let mut marked = vec![fill; len];
                samples.push(vec![fill; len]);
                marked[len - 1] = b'"';
                samples.push(marked);
            }
        }
        samples.push(b"eight-byte plain segment then \"q\" and \\x".to_vec());
        samples.push(b"a\xc3\xa9\xc3\xa9 multibyte before \"quote\"".to_vec());
        for buf in &samples {
            for start in 0..=buf.len() {
                assert_eq!(
                    SwarStringScanner.find_string_special(buf, start),
                    oracle(buf, start),
                    "start {start} in {buf:?}"
                );
            }
        }
        assert_eq!(SwarStringScanner.find_string_special(b"abc", 9), None, "start past end is absent");
    }
}
