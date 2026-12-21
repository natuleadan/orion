//! Candidate aggregation over the route index (one structural pass).
//!
//! `scan_method` picks the winning route for one method following the
//! historical precedence and first-error semantics; `scan_resolve` answers
//! every question `resolve` needs (decode-error flag, match, HEAD fallback,
//! per-candidate-valid `Allow` set) in a single pass over the candidates.

use std::collections::BTreeSet;

use super::RouteEntry;
use super::index::RouteIndex;
use super::pattern::MatchOptions;
use super::segments::{decode_path_component, probe_segments, score_cmp};

/// Ascending merge of two ascending index lists (bucket + global), lazily.
struct Merged<'a> {
    a: &'a [usize],
    b: &'a [usize],
    i: usize,
    j: usize,
}

impl Iterator for Merged<'_> {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        match (self.a.get(self.i), self.b.get(self.j)) {
            (Some(&x), Some(&y)) => {
                if x <= y {
                    self.i += 1;
                    Some(x)
                } else {
                    self.j += 1;
                    Some(y)
                }
            }
            (Some(&x), None) => {
                self.i += 1;
                Some(x)
            }
            (None, Some(&y)) => {
                self.j += 1;
                Some(y)
            }
            (None, None) => None,
        }
    }
}

/// Winning route index for `method`, or `None` when no candidate matches.
///
/// Candidates are visited in registration order (exact bucket merged with
/// the global bucket). The first structurally matching candidate whose
/// captures fail validation aborts with that error, exactly like the
/// historical full scan; only the winner is materialized by the caller.
pub(super) fn scan_method<H>(
    routes: &[RouteEntry<H>],
    index: &RouteIndex,
    method: &str,
    req: &[&str],
    options: &MatchOptions<'_>,
) -> Result<Option<usize>, crate::error::RestError> {
    let exact: &[usize] = req.first().map_or(&[], |first| index.exact_for(method, &lookup_key(first, options)));
    let global = index.global_for(method);
    let mut scratch: Vec<u8> = Vec::new();
    let mut best: Option<(usize, usize)> = None;
    for idx in (Merged { a: exact, b: global, i: 0, j: 0 }) {
        let entry = &routes[idx];
        let Some(third) = probe_segments(&entry.segments, req, &mut scratch, options)? else {
            continue;
        };
        let replace = match &best {
            None => true,
            Some((best_idx, best_third)) => {
                score_cmp(&entry.segments, third, &routes[*best_idx].segments, *best_third, req.len())
                    == core::cmp::Ordering::Greater
            }
        };
        if replace {
            best = Some((idx, third));
        }
    }
    Ok(best.map(|(idx, _third)| idx))
}

/// Aggregated answers for `resolve`/`allow_for` from one pass over every
/// candidate (all methods) for the request's first segment.
pub(super) struct ResolveScan {
    /// Some candidate structurally matched with an invalid capture.
    pub decode_error: bool,
    /// A valid candidate exists for the requested method.
    pub matched: bool,
    /// A valid candidate exists for `GET` (only consulted for `HEAD`).
    pub head_fallback: bool,
    /// Methods with at least one *valid* structural candidate.
    pub allow: BTreeSet<String>,
}

pub(super) fn scan_resolve<H>(
    routes: &[RouteEntry<H>],
    index: &RouteIndex,
    method: &str,
    req: &[&str],
    options: &MatchOptions<'_>,
) -> ResolveScan {
    let mut candidates: Vec<usize> = Vec::new();
    if let Some(first) = req.first() {
        for bucket in index.segment_methods(&lookup_key(first, options)) {
            candidates.extend(bucket.iter().copied());
        }
    }
    for bucket in index.global_methods() {
        candidates.extend(bucket.iter().copied());
    }
    candidates.sort_unstable();
    let mut scratch: Vec<u8> = Vec::new();
    let mut out = ResolveScan {
        decode_error: false,
        matched: false,
        head_fallback: false,
        allow: BTreeSet::new(),
    };
    for idx in candidates {
        let entry = &routes[idx];
        match probe_segments(&entry.segments, req, &mut scratch, options) {
            Err(_) => out.decode_error = true,
            Ok(None) => {}
            Ok(Some(_)) => {
                if entry.method == method {
                    out.matched = true;
                }
                if method == "HEAD" && entry.method == "GET" {
                    out.head_fallback = true;
                }
                out.allow.insert(entry.method.clone());
            }
        }
    }
    out
}

/// Sorted `Allow` value from a scan's method set, deriving `HEAD` from `GET`.
pub(super) fn format_allow(methods: &BTreeSet<String>) -> String {
    let mut methods = methods.clone();
    if methods.contains("GET") {
        methods.insert(String::from("HEAD"));
    }
    methods.into_iter().collect::<Vec<_>>().join(", ")
}

/// Bucket lookup key for a request first segment: percent-decodes
/// when encoded and ASCII-folds when insensitive, borrowing the
/// original segment whenever neither transformation applies.
fn lookup_key<'a>(first: &'a str, options: &MatchOptions<'_>) -> std::borrow::Cow<'a, str> {
    let insensitive = options.insensitive;
    let decoded: std::borrow::Cow<'_, str> = if first.contains('%') {
        std::borrow::Cow::Owned(decode_path_component(first).unwrap_or_else(|_e| String::from(first)))
    } else {
        std::borrow::Cow::Borrowed(first)
    };
    if insensitive && decoded.bytes().any(|byte| byte.is_ascii_uppercase()) {
        std::borrow::Cow::Owned(decoded.to_ascii_lowercase())
    } else {
        decoded
    }
}
