//! Content negotiation and bounded range parsing for the REST router.

use crate::error::RestError;

fn parse_q_milli(raw: &str) -> Option<u16> {
    let (whole, fraction) = raw.split_once('.').unwrap_or((raw, ""));
    let mut millis = match whole {
        "0" => 0_u16,
        "1" => 1_000_u16,
        _ => return None,
    };
    for (index, byte) in fraction.bytes().take(3).enumerate() {
        if !byte.is_ascii_digit() {
            return None;
        }
        let shift = 2_u32.saturating_sub(u32::try_from(index).unwrap_or(u32::MAX));
        millis = millis.checked_add(u16::from(byte - b'0') * 10_u16.pow(shift))?;
    }
    (millis <= 1_000).then_some(millis)
}

fn quality<'a>(params: impl Iterator<Item = &'a str>) -> u16 {
    for param in params {
        if let Some(raw) = param.trim().strip_prefix("q=")
            && let Some(milli) = parse_q_milli(raw.trim())
        {
            return milli;
        }
    }
    1_000
}

/// Negotiates `Accept` with `q=` weights, preferring specificity over wildcards.
///
/// An explicit `q=0` excludes a media type; no acceptable offer yields `406`.
///
/// # Errors
///
/// Returns [`RestError::NotAcceptable`] when no offered media type is acceptable.
pub fn negotiate_accept<'a>(accept: Option<&str>, offered: &[&'a str]) -> Result<&'a str, RestError> {
    let Some(header) = accept else {
        return offered.first().copied().ok_or(RestError::NotAcceptable);
    };
    let preferences: Vec<&str> = header
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect();
    let mut best: Option<(u16, u8, usize, &'a str)> = None;
    for (order, &candidate) in offered.iter().enumerate() {
        let (candidate_type, _) = candidate.split_once('/').unwrap_or((candidate, ""));
        for preference in &preferences {
            let mut pieces = preference.split(';');
            let media = pieces.next().unwrap_or("").trim();
            let q_milli = quality(pieces);
            if q_milli == 0 {
                continue;
            }
            let specificity = if media.eq_ignore_ascii_case(candidate) {
                2_u8
            } else if let Some(prefix) = media.strip_suffix("/*")
                && prefix.eq_ignore_ascii_case(candidate_type)
            {
                1_u8
            } else if media == "*/*" {
                0_u8
            } else {
                continue;
            };
            let rank = (q_milli, specificity);
            let replace = match best {
                None => true,
                Some((best_q, best_specificity, best_order, _)) => {
                    rank > (best_q, best_specificity)
                        || (rank == (best_q, best_specificity) && order < best_order)
                }
            };
            if replace {
                best = Some((q_milli, specificity, order, candidate));
            }
        }
    }
    best.map(|(_, _, _, media)| media)
        .ok_or(RestError::NotAcceptable)
}

/// Parses at most `max_ranges` byte ranges against the total representation length.
///
/// # Errors
///
/// Returns [`RestError::BadRequest`] for a malformed unit, range or integer, and
/// [`RestError::RangeNotSatisfiable`] when the count or bounds are invalid.
pub fn parse_ranges_bounded(
    header: &str,
    max_ranges: usize,
    total_len: u64,
) -> Result<Vec<(u64, u64)>, RestError> {
    let spec = header
        .trim()
        .strip_prefix("bytes=")
        .ok_or(RestError::BadRequest("invalid range unit"))?;
    let entries: Vec<&str> = spec.split(',').map(str::trim).collect();
    if entries.is_empty() || entries.len() > max_ranges {
        return Err(RestError::RangeNotSatisfiable);
    }
    let mut ranges = Vec::with_capacity(entries.len());
    for entry in entries {
        let (start_text, end_text) = entry
            .split_once('-')
            .ok_or(RestError::BadRequest("invalid range spec"))?;
        let start: u64 = start_text
            .trim()
            .parse()
            .map_err(|_err| RestError::BadRequest("invalid range start"))?;
        let end = if end_text.trim().is_empty() {
            total_len
                .checked_sub(1)
                .ok_or(RestError::RangeNotSatisfiable)?
        } else {
            end_text
                .trim()
                .parse()
                .map_err(|_err| RestError::BadRequest("invalid range end"))?
        };
        if start > end || end >= total_len {
            return Err(RestError::RangeNotSatisfiable);
        }
        ranges.push((start, end));
    }
    Ok(ranges)
}

#[cfg(test)]
mod tests {
    use super::{negotiate_accept, parse_q_milli, parse_ranges_bounded};
    use crate::error::RestError;

    #[test]
    fn accept_rejects_zero_and_prefers_specificity() {
        assert_eq!(
            negotiate_accept(Some("application/json;q=0"), &["application/json"]),
            Err(RestError::NotAcceptable)
        );
        assert_eq!(
            negotiate_accept(
                Some("*/*, application/xml"),
                &["application/json", "application/xml"]
            ),
            Ok("application/xml"),
            "exact offer outranks a wildcard at equal quality"
        );
        assert_eq!(
            negotiate_accept(
                Some("application/*, application/json"),
                &["text/plain", "application/json"]
            ),
            Ok("application/json"),
            "exact offer outranks a type wildcard"
        );
        assert_eq!(
            negotiate_accept(Some("application/json;q=0, text/plain;q=0.8"), &["text/plain"]),
            Ok("text/plain")
        );
        assert_eq!(
            negotiate_accept(Some("application/xml"), &["application/json"]),
            Err(RestError::NotAcceptable)
        );
        assert_eq!(parse_q_milli("0.8"), Some(800));
        assert_eq!(parse_q_milli("1"), Some(1_000));
        assert_eq!(parse_q_milli("0"), Some(0));
    }

    #[test]
    fn bounded_ranges_cap_work_against_abuse() {
        assert_eq!(
            parse_ranges_bounded("bytes=0-1,2-3", 2, 100),
            Ok(vec![(0, 1), (2, 3)])
        );
        assert_eq!(
            parse_ranges_bounded("bytes=0-1,2-3,4-5", 2, 100),
            Err(RestError::RangeNotSatisfiable)
        );
        assert_eq!(
            parse_ranges_bounded("bytes=0-1", 0, 100),
            Err(RestError::RangeNotSatisfiable)
        );
        assert_eq!(
            parse_ranges_bounded("bytes=99-100", 2, 100),
            Err(RestError::RangeNotSatisfiable)
        );
        assert_eq!(
            parse_ranges_bounded("items=0-1", 2, 100),
            Err(RestError::BadRequest("invalid range unit"))
        );
    }
}
