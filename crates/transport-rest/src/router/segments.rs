//! Segment matching and strict path-parameter percent decoding.

use std::cmp::Reverse;
use std::collections::BTreeMap;

use orion_contracts::{Constraint, DecodedStr, MaxBytes, Uuid};

use crate::error::RestError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Segment {
    Exact(String),
    Param(String),
    Wildcard(String),
}

pub(super) fn segments_conflict(existing: &[Segment], candidate: &[Segment]) -> bool {
    existing.len() == candidate.len()
        && existing.iter().zip(candidate.iter()).all(|(a, b)| match (a, b) {
            (Segment::Exact(x), Segment::Exact(y)) => x == y,
            (Segment::Param(_), Segment::Param(_))
            | (Segment::Wildcard(_), Segment::Wildcard(_)) => true,
            _ => false,
        })
}

pub(super) fn split_path(path: &str) -> Vec<&str> {
    path.trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect()
}

/// Precedence score: per-segment ranks compared lexicographically
/// (exact 2 > param 1 > wildcard 0), then shorter pattern, then later index.
pub(super) type RouteScore = (Vec<u8>, Reverse<usize>, usize);

type SegmentMatch = Option<(RouteScore, BTreeMap<String, String>)>;

pub(super) fn match_segments(pattern: &[Segment], req: &[&str]) -> Result<SegmentMatch, RestError> {
    let mut raw_params: Vec<(&str, &str)> = Vec::new();
    let mut ranks: Vec<u8> = Vec::with_capacity(pattern.len());

    for (idx, seg) in pattern.iter().enumerate() {
        match seg {
            Segment::Wildcard(name) => {
                if idx > req.len() {
                    return Ok(None);
                }
                let mut decoded: Vec<String> = Vec::with_capacity(req.len() - idx);
                for raw in &req[idx..] {
                    decoded.push(decode_path_component(raw)?);
                    ranks.push(0);
                }
                let rest = decoded.join("/");
                let mut params = BTreeMap::new();
                for (param_name, raw) in raw_params {
                    params.insert(String::from(param_name), decode_path_component(raw)?);
                }
                params.insert(name.clone(), rest);
                return Ok(Some(((ranks, Reverse(pattern.len()), idx), params)));
            }
            Segment::Exact(lit) => {
                if req.get(idx) != Some(&lit.as_str()) {
                    return Ok(None);
                }
                ranks.push(2);
            }
            Segment::Param(name) => {
                let Some(val) = req.get(idx) else {
                    return Ok(None);
                };
                raw_params.push((name.as_str(), val));
                ranks.push(1);
            }
        }
    }
    if pattern.len() != req.len() {
        return Ok(None);
    }
    let mut params = BTreeMap::new();
    for (param_name, raw) in raw_params {
        params.insert(String::from(param_name), decode_path_component(raw)?);
    }
    Ok(Some(((ranks, Reverse(pattern.len()), pattern.len()), params)))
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
pub fn parse_query_strict(query: &str) -> Result<BTreeMap<String, String>, RestError> {
    let mut map = BTreeMap::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (raw_key, raw_value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = decode_component(raw_key).map_err(|_err| RestError::BadRequest("invalid query parameter"))?;
        let value = decode_component(raw_value).map_err(|_err| RestError::BadRequest("invalid query parameter"))?;
        if map.insert(key, value).is_some() {
            return Err(RestError::BadRequest("duplicate query parameter rejected"));
        }
    }
    Ok(map)
}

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

/// Parses `application/x-www-form-urlencoded` with explicit HPP policy.
///
/// Keys ending in `[]` fold onto their base key, so repeated array
/// notation collects under one entry (and counts as duplicates under
/// the strict policy). The total number of values is capped at
/// [`MAX_FORM_VALUES`]. This folding is form-only; strict query
/// parsing keeps every key distinct.
///
/// # Errors
///
/// Returns [`RestError::BadRequest`] on duplicate keys under [`DuplicateParamPolicy::Reject`],
/// on malformed percent escapes, on an empty key (including an empty
/// array base), or when the value cap is exceeded. Checks run in
/// order: empty key, value decode, value cap, then duplicates; the
/// cap counts values, not bytes.
pub fn parse_form_urlencoded(
    input: &str,
    policy: DuplicateParamPolicy,
) -> Result<BTreeMap<String, Vec<String>>, RestError> {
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
        if total > MAX_FORM_VALUES {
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
