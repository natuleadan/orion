//! Segment matching and strict path-parameter percent decoding.

use std::collections::BTreeMap;

use orion_contracts::{Constraint, DecodedStr, MaxBytes, Uuid};

use crate::error::RestError;

use super::pattern::{BuiltinSpec, ConstraintPredicate, ConstraintRegistry, MatchOptions, MixedCaptures, ParsedCustom, Segment, SegmentPart, constraint_allows, eval_builtin, is_wildcard, match_mixed, split_constraint_args};

pub(super) fn segments_conflict(
    existing: &[Segment],
    candidate: &[Segment],
    options: &MatchOptions<'_>,
) -> bool {
    fn mixed_shape(parts: &[super::pattern::SegmentPart]) -> Vec<(String, Option<String>)> {
        parts
            .iter()
            .map(|part| match part {
                super::pattern::SegmentPart::Literal(lit) => (lit.clone(), None),
                super::pattern::SegmentPart::Capture { constraint, .. } => (String::new(), constraint.clone()),
            })
            .collect()
    }
    fn lit_eq(a: &str, b: &str, options: &MatchOptions<'_>) -> bool {
        a == b || (options.insensitive && a.eq_ignore_ascii_case(b))
    }
    existing.len() == candidate.len()
        && existing.iter().zip(candidate.iter()).all(|(a, b)| match (a, b) {
            (Segment::Exact(x), Segment::Exact(y)) => lit_eq(x, y, options),
            (Segment::Param(_), Segment::Param(_))
            | (Segment::Wildcard(_), Segment::Wildcard(_))
            | (Segment::WildcardRequired(_), Segment::WildcardRequired(_)) => true,
            (Segment::Constrained { constraint: x, .. }, Segment::Constrained { constraint: y, .. }) => x == y,
            (Segment::Mixed(x), Segment::Mixed(y)) => {
                mixed_shape(x).len() == mixed_shape(y).len()
                    && mixed_shape(x)
                        .iter()
                        .zip(mixed_shape(y).iter())
                        .all(|((lx, cx), (ly, cy))| lit_eq(lx, ly, options) && cx == cy)
            }
            _ => false,
        })
}

/// Structural probe: matches without decoding captures, then validates them.
///
/// Returns the score's third component (wildcard position, or the full
/// pattern length when there is no wildcard) on a structural match whose
/// captures all decode cleanly, `None` when the pattern does not match, and
/// the first capture error in the historical decode order (wildcard tail
/// first, then prior params) when a structurally matching pattern holds an
/// invalid capture. Validation runs only after complete structural success:
/// a length or literal mismatch is `None`, never an error.
enum PendingCapture {
    Whole { idx: usize, constraint: Option<String>, spec: Option<BuiltinSpec>, custom: Option<ParsedCustom> },
    Mixed(MixedCaptures),
}

fn match_one(
    seg: &Segment,
    raw: Option<&str>,
    req_idx: usize,
    pending: &mut Vec<PendingCapture>,
    options: &MatchOptions<'_>,
) -> Result<bool, RestError> {
    match seg {
        Segment::Exact(lit) => Ok(match raw {
            Some(raw) => {
                raw == lit.as_str()
                    || (options.insensitive && raw.eq_ignore_ascii_case(lit))
                    || (raw.contains('%')
                        && decode_path_component(raw).is_ok_and(|decoded| decoded == *lit || (options.insensitive && decoded.eq_ignore_ascii_case(lit))))
            }
            None => false,
        }),
        Segment::Param(_) => {
            if raw.is_none() {
                return Ok(false);
            }
            pending.push(PendingCapture::Whole { idx: req_idx, constraint: None, spec: None, custom: None });
            Ok(true)
        }
        Segment::Constrained { constraint, spec, custom, .. } => {
            if raw.is_none() {
                return Ok(false);
            }
            pending.push(PendingCapture::Whole { idx: req_idx, constraint: Some(constraint.clone()), spec: *spec, custom: custom.clone() });
            Ok(true)
        }
        Segment::Mixed(parts) => {
            let Some(raw) = raw else {
                return Ok(false);
            };
            let decoded = match decode_path_component(raw) {
                Ok(decoded) => decoded,
                Err(error) => {
                    let plausible = match parts.first() {
                        Some(SegmentPart::Literal(lit)) => {
                            raw.starts_with(lit.as_str())
                                || (options.insensitive && raw.get(..lit.len()).is_some_and(|head| head.eq_ignore_ascii_case(lit)))
                        }
                        Some(SegmentPart::Capture { .. }) => true,
                        None => false,
                    };
                    if plausible {
                        return Err(error);
                    }
                    return Ok(false);
                }
            };
            let Some(captures) = match_mixed(parts, &decoded, options) else {
                return Ok(false);
            };
            pending.push(PendingCapture::Mixed(captures));
            Ok(true)
        }
        Segment::Wildcard(_) | Segment::WildcardRequired(_) => Ok(false),
    }
}

fn custom_allows(registry: &ConstraintRegistry, custom: &ParsedCustom, value: &str) -> bool {
    match registry.get(&custom.base) {
        Some(ConstraintPredicate::WithArgs(predicate)) => predicate(value, &custom.args),
        Some(ConstraintPredicate::Simple(predicate)) => custom.args.is_empty() && predicate(value),
        None => false,
    }
}

pub(super) fn probe_segments(
    pattern: &[Segment],
    req: &[&str],
    scratch: &mut Vec<u8>,
    options: &MatchOptions<'_>,
) -> Result<Option<usize>, RestError> {
    let constraints = options.constraints;
    let mut pending: Vec<PendingCapture> = Vec::new();
    let constraints_ok = |pending: &[PendingCapture]| -> bool {
        pending.iter().all(|entry| match entry {
            PendingCapture::Whole { idx, constraint: Some(name), spec, custom } => {
                let decoded = decode_path_component(req[*idx]).unwrap_or_default();
                if let Some(custom) = custom {
                    custom_allows(constraints, custom, &decoded)
                } else if constraints.contains_key(split_constraint_args(name).0) {
                    constraint_allows(constraints, name, &decoded)
                } else {
                    spec.map_or_else(|| constraint_allows(constraints, name, &decoded), |parsed| eval_builtin(parsed, &decoded))
                }
            }
            PendingCapture::Whole { constraint: None, .. } => true,
            PendingCapture::Mixed(captures) => captures.iter().all(|(_, value, constraint, spec, custom)| {
                if let Some(custom) = custom {
                    custom_allows(constraints, custom, value)
                } else if constraint.as_ref().is_some_and(|name| constraints.contains_key(split_constraint_args(name).0)) {
                    constraint.as_ref().is_none_or(|name| constraint_allows(constraints, name, value))
                } else {
                    spec.map_or_else(
                        || constraint.as_ref().is_none_or(|name| constraint_allows(constraints, name, value)),
                        |parsed| eval_builtin(parsed, value),
                    )
                }
            }),
        })
    };
    if let Some(w) = pattern.iter().position(is_wildcard) {
        let suffix_len = pattern.len() - w - 1;
        if req.len() < w + suffix_len {
            return Ok(None);
        }
        let middle_len = req.len() - w - suffix_len;
        if matches!(pattern[w], Segment::WildcardRequired(_)) && middle_len == 0 {
            return Ok(None);
        }
        for (idx, seg) in pattern[..w].iter().enumerate() {
            if !match_one(seg, req.get(idx).copied(), idx, &mut pending, options)? {
                return Ok(None);
            }
        }
        for i in 0..suffix_len {
            let ridx = req.len() - suffix_len + i;
            if !match_one(&pattern[w + 1 + i], req.get(ridx).copied(), ridx, &mut pending, options)? {
                return Ok(None);
            }
        }
        for raw in &req[w..w + middle_len] {
            validate_capture(raw, scratch)?;
        }
        for entry in &pending {
            if let PendingCapture::Whole { idx, .. } = entry {
                validate_capture(req[*idx], scratch)?;
            }
        }
        if !constraints_ok(&pending) {
            return Ok(None);
        }
        return Ok(Some(w));
    }
    for (idx, seg) in pattern.iter().enumerate() {
        if !match_one(seg, req.get(idx).copied(), idx, &mut pending, options)? {
            return Ok(None);
        }
    }
    if pattern.len() != req.len() {
        return Ok(None);
    }
    for entry in &pending {
        if let PendingCapture::Whole { idx, .. } = entry {
            validate_capture(req[*idx], scratch)?;
        }
    }
    if !constraints_ok(&pending) {
        return Ok(None);
    }
    Ok(Some(pattern.len()))
}

/// Validates one raw capture decodes to UTF-8 text, reusing `scratch`
/// instead of allocating the decoded string. Error texts match
/// [`decode_path_component`] exactly.
fn validate_capture(raw: &str, scratch: &mut Vec<u8>) -> Result<(), RestError> {
    scratch.clear();
    let bytes = raw.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                if index + 2 >= bytes.len() {
                    return Err(RestError::BadRequest("malformed percent escape"));
                }
                let high = hex_digit(bytes[index + 1])
                    .ok_or(RestError::BadRequest("malformed percent escape"))?;
                let low = hex_digit(bytes[index + 2])
                    .ok_or(RestError::BadRequest("malformed percent escape"))?;
                scratch.push(high * 16 + low);
                index += 3;
            }
            byte => {
                scratch.push(byte);
                index += 1;
            }
        }
    }
    core::str::from_utf8(scratch).map_err(|_e| RestError::BadRequest("invalid utf-8 parameter"))?;
    Ok(())
}

/// Streaming equivalent of the historical precedence tuple
/// `(ranks, Reverse(pattern.len()), third)`: ranks are compared
/// lexicographically over the request's segment positions (a wildcard
/// contributes 0 from its position on), then shorter patterns win, then
/// the third component decides. Allocates nothing.
pub(super) fn score_cmp(
    a: &[Segment],
    a_third: usize,
    b: &[Segment],
    b_third: usize,
    req_len: usize,
) -> core::cmp::Ordering {
    use core::cmp::Ordering;
    let a_wild = a.iter().position(|s| matches!(s, Segment::Wildcard(_) | Segment::WildcardRequired(_)));
    let b_wild = b.iter().position(|s| matches!(s, Segment::Wildcard(_) | Segment::WildcardRequired(_)));
    for i in 0..req_len {
        let ord = rank_at(a, a_wild, i, req_len).cmp(&rank_at(b, b_wild, i, req_len));
        if ord != Ordering::Equal {
            return ord;
        }
    }
    b.len().cmp(&a.len()).then_with(|| a_third.cmp(&b_third))
}

fn seg_rank(seg: Option<&Segment>) -> u8 {
    match seg {
        Some(Segment::Exact(_)) => 2,
        Some(Segment::Param(_) | Segment::Constrained { .. } | Segment::Mixed(_)) => 1,
        _ => 0,
    }
}

fn rank_at(pattern: &[Segment], wild_at: Option<usize>, i: usize, req_len: usize) -> u8 {
    if let Some(w) = wild_at {
        let suffix_len = pattern.len() - w - 1;
        if i >= w && i < req_len.saturating_sub(suffix_len) {
            return 0;
        }
        let pidx = if i < w { i } else { w + 1 + (i - req_len.saturating_sub(suffix_len)) };
        return seg_rank(pattern.get(pidx));
    }
    seg_rank(pattern.get(i))
}

/// Materializes captures for a pattern already proven by [`probe_segments`]:
/// strict percent-decoding exactly as the historical matcher did.
pub(super) fn materialize_params(
    pattern: &[Segment],
    req: &[&str],
    options: &MatchOptions<'_>,
) -> Result<BTreeMap<String, String>, RestError> {
    let wild_at = pattern.iter().position(is_wildcard);
    let suffix_len = wild_at.map_or(0, |w| pattern.len() - w - 1);
    let mut params = BTreeMap::new();
    for (idx, seg) in pattern.iter().enumerate() {
        let ridx = match wild_at {
            Some(w) if idx > w => req.len() - (pattern.len() - idx),
            _ => idx,
        };
        match seg {
            Segment::Wildcard(name) | Segment::WildcardRequired(name) => {
                let end = req.len() - suffix_len;
                let mut decoded: Vec<String> = Vec::with_capacity(end - idx);
                for raw in &req[idx..end] {
                    decoded.push(decode_path_component(raw)?);
                }
                params.insert(name.clone(), decoded.join("/"));
            }
            Segment::Exact(_) => {}
            Segment::Param(name) | Segment::Constrained { name, .. } => {
                params.insert(String::from(name), decode_path_component(req[ridx])?);
            }
            Segment::Mixed(parts) => {
                let decoded = decode_path_component(req[ridx])?;
                if let Some(captures) = match_mixed(parts, &decoded, options) {
                    for (cap_name, value, _constraint, _spec, _custom) in captures {
                        params.insert(cap_name, value);
                    }
                }
            }
        }
    }
    Ok(params)
}

/// Percent-decodes a path capture without translating `+` (reserved in paths).
pub(super) fn decode_path_component(raw: &str) -> Result<String, RestError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                if index + 2 >= bytes.len() {
                    return Err(RestError::BadRequest("malformed percent escape"));
                }
                let high = hex_digit(bytes[index + 1])
                    .ok_or(RestError::BadRequest("malformed percent escape"))?;
                let low = hex_digit(bytes[index + 2])
                    .ok_or(RestError::BadRequest("malformed percent escape"))?;
                out.push(high * 16 + low);
                index += 3;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_e| RestError::BadRequest("invalid utf-8 parameter"))
}

/// Validates a path parameter via `ValueTransformer` (`Uuid`, `i64`, or `DecodedStr`), returning `400` on failure.
///
/// # Errors
///
/// Returns [`RestError::BadRequest`] if the parameter violates the expected type.
pub fn parse_uuid_param(raw: &str) -> Result<Uuid, RestError> {
    Uuid::parse_str(raw).map_err(|_e| RestError::BadRequest("invalid uuid path parameter"))
}

/// Validates a string path/query parameter against [`Constraint`]s (`400` on failure).
///
/// # Errors
///
/// Returns [`RestError::BadRequest`] if validation fails.
pub fn parse_constrained_param<'a>(
    raw: &'a str,
    max: MaxBytes,
    constraints: &[Constraint],
) -> Result<DecodedStr<'a>, RestError> {
    DecodedStr::parse(raw, max, constraints)
        .map_err(|_e| RestError::BadRequest("invalid parameter format"))
}

/// Parses query string strictly rejecting HTTP Parameter Pollution (duplicate keys -> `400`).
///
/// Keys are not folded here: `ids[]` stays distinct from `ids`
/// (folding is [`parse_form_urlencoded`]'s contract).
///
/// # Errors
///
/// Returns [`RestError::BadRequest`] on duplicate query keys.
pub fn parse_query_strict(query: &str) -> Result<BTreeMap<String, String>, RestError> { parse_query_strict_with_policy(query, DuplicateParamPolicy::Reject) }

/// Policy for repeated keys in `application/x-www-form-urlencoded` payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DuplicateParamPolicy {
 /// Reject any repeated key (`400`) to prevent HPP.
    Reject,
 /// Collect repeated values only where the caller explicitly opted in.
    Collect,
}

/// Maximum total values accepted by [`parse_form_urlencoded`] per body.
pub const MAX_FORM_VALUES: usize = 2048;

/// Parses strict query parameters under an explicit duplicate policy (`Reject` fails on repeats; `Collect` keeps the last value).
///
/// # Errors
///
/// Returns [`RestError::BadRequest`] on malformed escapes or (under `Reject`) duplicate keys.
pub fn parse_query_strict_with_policy(query: &str, policy: DuplicateParamPolicy) -> Result<BTreeMap<String, String>, RestError> {
    let mut map = BTreeMap::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (raw_key, raw_value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = decode_component(raw_key).map_err(|_err| RestError::BadRequest("invalid query parameter"))?;
        let value = decode_component(raw_value).map_err(|_err| RestError::BadRequest("invalid query parameter"))?;
        if map.insert(key, value).is_some() && policy == DuplicateParamPolicy::Reject {
            return Err(RestError::BadRequest("duplicate query parameter rejected"));
        }
    }
    Ok(map)
}

/// Parses `application/x-www-form-urlencoded` with explicit HPP policy and the [`MAX_FORM_VALUES`] cap.
///
/// Keys ending in `[]` fold onto their base key. Checks run in order: empty key, value decode, value cap, then duplicates.
///
/// # Errors
///
/// Returns [`RestError::BadRequest`] on duplicate keys under [`DuplicateParamPolicy::Reject`], malformed escapes, empty keys, or cap overflow.
pub fn parse_form_urlencoded(input: &str, policy: DuplicateParamPolicy) -> Result<BTreeMap<String, Vec<String>>, RestError> { parse_form_urlencoded_with_limit(input, policy, MAX_FORM_VALUES) }

/// Parses `application/x-www-form-urlencoded` with an explicit value cap.
///
/// # Errors
///
/// Returns [`RestError::BadRequest`] like [`parse_form_urlencoded`], or when the value count exceeds `max_values`.
pub fn parse_form_urlencoded_with_limit(input: &str, policy: DuplicateParamPolicy, max_values: usize) -> Result<BTreeMap<String, Vec<String>>, RestError> {
    let mut values: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut total = 0_usize;
    for pair in input.split('&').filter(|part| !part.is_empty()) {
        let (key, raw) = pair.split_once('=').unwrap_or((pair, ""));
        let key = decode_component(key)?;
        let key = key.strip_suffix("[]").unwrap_or(key.as_str());
        if key.is_empty() {
            return Err(RestError::BadRequest("invalid form parameter"));
        }
        let value = decode_component(raw)?;
        total += 1;
        if total > max_values {
            return Err(RestError::BadRequest("too many form parameters"));
        }
        let entry = values.entry(key.to_owned()).or_default();
        if !entry.is_empty() && policy == DuplicateParamPolicy::Reject {
            return Err(RestError::BadRequest("duplicate form parameter rejected"));
        }
        entry.push(value);
    }
    Ok(values)
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

pub(super) fn decode_component(raw: &str) -> Result<String, RestError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                if index + 2 >= bytes.len() {
                    return Err(RestError::BadRequest("malformed percent escape"));
                }
                let high = hex_digit(bytes[index + 1])
                    .ok_or(RestError::BadRequest("malformed percent escape"))?;
                let low = hex_digit(bytes[index + 2])
                    .ok_or(RestError::BadRequest("malformed percent escape"))?;
                out.push(high * 16 + low);
                index += 3;
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_e| RestError::BadRequest("invalid utf-8 parameter"))
}
