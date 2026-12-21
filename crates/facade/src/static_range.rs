//! RFC 9110 byte-range parsing and bounded `multipart/byteranges` construction.

use std::fmt::Write as _;

/// Inclusive byte range inside a representation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ByteRange {
    pub(super) start: usize,
    pub(super) end: usize,
}

/// Result of interpreting a `Range` header for a representation length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum RangeSelection {
    /// Serve the complete representation (`200`); header absent/ignored.
    Full,
    /// No satisfiable range: respond `416 Range Not Satisfiable`.
    Unsatisfiable,
    /// One or more satisfiable ranges.
    Ranges(Vec<ByteRange>),
}

/// Maximum number of ranges served in one multipart response.
/// Shared handler/static range cap default (builder can raise the handler side).
pub(super) const MAX_RANGES: usize = 16;

/// Parses a `Range` header; unknown units return [`RangeSelection::Full`].
#[cfg(test)]
pub(super) fn parse_range(header: &str, total: usize) -> RangeSelection {
    parse_range_capped(header, total, MAX_RANGES)
}

/// Parses ranges with an explicit cap (`0` selects [`MAX_RANGES`]).
pub(super) fn parse_range_capped(header: &str, total: usize, cap: usize) -> RangeSelection {
    if total == 0 {
        return RangeSelection::Full;
    }
    let header = header.trim();
    let Some((unit, spec)) = header.split_once('=') else {
        return RangeSelection::Unsatisfiable;
    };
    if !unit.eq_ignore_ascii_case("bytes") {
        return RangeSelection::Full;
    }
    let mut ranges = Vec::new();
    for item in spec.split(',') {
        let item = item.trim_matches([' ', '\t']);
        if item.is_empty() {
            continue;
        }
        let Some((start_text, end_text)) = item.split_once('-') else {
            return RangeSelection::Unsatisfiable;
        };
        if !digits_only(start_text) || !digits_only(end_text) || (start_text.is_empty() && end_text.is_empty()) {
            return RangeSelection::Unsatisfiable;
        }
        if start_text.is_empty() {
            let Some(suffix) = end_text.parse::<usize>().ok() else {
                return RangeSelection::Unsatisfiable;
            };
            if suffix == 0 {
                continue;
            }
            let start = total.saturating_sub(suffix);
            ranges.push(ByteRange { start, end: total - 1 });
            continue;
        }
        let Some(start) = start_text.parse::<usize>().ok() else {
            return RangeSelection::Unsatisfiable;
        };
        if end_text.is_empty() {
            if start < total {
                ranges.push(ByteRange { start, end: total - 1 });
            }
            continue;
        }
        let Some(end) = end_text.parse::<usize>().ok() else {
            return RangeSelection::Unsatisfiable;
        };
        if start > end {
            return RangeSelection::Unsatisfiable;
        }
        if start < total {
            ranges.push(ByteRange { start, end: end.min(total - 1) });
        }
    }
    if ranges.is_empty() {
        return RangeSelection::Unsatisfiable;
    }
    let effective_cap = if cap == 0 { MAX_RANGES } else { cap };
    if ranges.len() > effective_cap {
        return RangeSelection::Unsatisfiable;
    }
    RangeSelection::Ranges(ranges)
}

fn digits_only(text: &str) -> bool {
    text.bytes().all(|byte| byte.is_ascii_digit())
}

/// Builds a deterministic boundary derived from the validators and ranges.
pub(super) fn multipart_boundary(etag: &str, ranges: &[ByteRange]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in etag.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    for range in ranges {
        for byte in range.start.to_le_bytes().into_iter().chain(range.end.to_le_bytes()) {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    }
    format!("orion-{hash:016x}")
}

/// Builds a `multipart/byteranges` body with per-part `content-range` headers.
pub(super) fn build_multipart_body(
    bytes: &[u8],
    ranges: &[ByteRange],
    total: usize,
    content_type: &str,
    boundary: &str,
) -> Vec<u8> {
    let mut out = Vec::new();
    for range in ranges {
        let mut header = String::new();
        let _ = write!(
            header,
            "--{boundary}\r\ncontent-type: {content_type}\r\ncontent-range: bytes {}-{}/{total}\r\n\r\n",
            range.start, range.end
        );
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(&bytes[range.start..=range.end]);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::{ByteRange, RangeSelection, parse_range};

    #[test]
    fn parses_single_suffix_open_and_multiple_ranges() {
        assert_eq!(parse_range("bytes=0-6", 10), RangeSelection::Ranges(vec![ByteRange { start: 0, end: 6 }]), "closed range");
        assert_eq!(parse_range("bytes=-4", 10), RangeSelection::Ranges(vec![ByteRange { start: 6, end: 9 }]), "suffix range");
        assert_eq!(parse_range("bytes=5-", 10), RangeSelection::Ranges(vec![ByteRange { start: 5, end: 9 }]), "open range");
        assert_eq!(
            parse_range("bytes=0-1, 4-5", 10),
            RangeSelection::Ranges(vec![ByteRange { start: 0, end: 1 }, ByteRange { start: 4, end: 5 }]),
            "multiple ranges"
        );
        assert_eq!(parse_range("bytes=5-99", 10), RangeSelection::Ranges(vec![ByteRange { start: 5, end: 9 }]), "clamped end");
    }

    #[test]
    fn ignores_unknown_units_and_rejects_malformed_or_excessive_ranges() {
        assert_eq!(parse_range("items=0-1", 10), RangeSelection::Full, "unknown unit ignored");
        assert_eq!(parse_range("bytes =0-1", 10), RangeSelection::Full, "OWS around equals ignored");
        assert_eq!(parse_range("Bytes=0-1", 10), RangeSelection::Ranges(vec![ByteRange { start: 0, end: 1 }]), "unit case-insensitive");
        assert_eq!(parse_range("bytes=0-1", 0), RangeSelection::Full, "zero-length ignores range");
        for bad in ["bytes=+1-2", "bytes=0 -1", "bytes=abc", "bytes=5-2", "bytes=20-30", "bytes=-0", "bytes="] {
            assert_eq!(parse_range(bad, 10), RangeSelection::Unsatisfiable, "rejected range {bad}");
        }
        let nine = format!("bytes={}", (0..9).map(|idx| format!("{idx}-{idx}")).collect::<Vec<_>>().join(","));
        assert!(matches!(parse_range(&nine, 100), RangeSelection::Ranges(_)), "nine ranges within the unified default cap");
        let many = format!("bytes={}", (0..17).map(|idx| format!("{idx}-{idx}")).collect::<Vec<_>>().join(","));
        assert_eq!(parse_range(&many, 100), RangeSelection::Unsatisfiable, "more than sixteen ranges rejected");
    }
}
