//! Route pattern parsing: segment model, inline constraints, mixed
//! segments, optional expansion, and URL building from patterns.

use std::collections::BTreeMap;
use std::sync::Arc;

use orion_contracts::Uuid;

/// Options threaded through structural probing.
#[derive(Clone, Copy)]
pub(super) struct MatchOptions<'a> {
    /// ASCII case-insensitive literal comparison.
    pub insensitive: bool,
    /// Named constraint predicates available to patterns.
    pub constraints: &'a ConstraintRegistry,
}

impl core::fmt::Debug for MatchOptions<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("MatchOptions")
            .field("insensitive", &self.insensitive)
            .field("constraints", &self.constraints.len())
            .finish_non_exhaustive()
    }
}

/// Value-only constraint predicate.
pub type SimpleConstraintFn = Arc<dyn Fn(&str) -> bool + Send + Sync>;
/// Argument-aware constraint predicate.
pub type WithArgsConstraintFn = Arc<dyn Fn(&str, &[String]) -> bool + Send + Sync>;

/// Named capture predicate: plain value check or argument-aware /// check receiving the pattern-supplied arguments.
#[derive(Clone)]
#[non_exhaustive]
pub enum ConstraintPredicate {
    /// Value-only predicate.
    Simple(SimpleConstraintFn),
    /// Predicate receiving `(value, args)` from `name(a,b)` patterns.
    WithArgs(WithArgsConstraintFn),
}

/// Named capture predicates for inline pattern constraints.
pub type ConstraintRegistry = BTreeMap<String, ConstraintPredicate>;

impl core::fmt::Debug for ConstraintPredicate {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { f.write_str(match self { Self::Simple(_) => "Simple(..)", Self::WithArgs(_) => "WithArgs(..)" }) }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ParsedCustom { pub(super) base: String, pub(super) args: Arc<[String]> }

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SegmentPart {
    Literal(String),
    Capture { name: String, constraint: Option<String>, spec: Option<BuiltinSpec>, custom: Option<ParsedCustom> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Segment {
    Exact(String),
    Param(String),
    Constrained { name: String, constraint: String, spec: Option<BuiltinSpec>, custom: Option<ParsedCustom> },
    Mixed(Vec<SegmentPart>),
    Wildcard(String),
    WildcardRequired(String),
}

/// Captures produced by one mixed segment: name, value,
/// constraint source text, and its pre-parsed built-in spec.
pub(super) type MixedCaptures = Vec<(String, String, Option<String>, Option<BuiltinSpec>, Option<ParsedCustom>)>;

pub(super) fn is_wildcard(seg: &Segment) -> bool {
    matches!(seg, Segment::Wildcard(_) | Segment::WildcardRequired(_))
}

/// Parsed form of a built-in constraint specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BuiltinSpec {
    Int,
    Uint,
    Bool,
    Uuid,
    Float,
    Alpha,
    Alnum,
    Hex,
    Datetime,
    Len(i64),
    MinLen(i64),
    MaxLen(i64),
    BetweenLen(i64, i64),
    MinValue(i64),
    MaxValue(i64),
    RangeValue(i64, i64),
}

fn parse_builtin_args(rest: &str) -> Vec<i64> {
    let body = rest.trim_start_matches('(').trim_end_matches(')');
    if body.is_empty() { return Vec::new(); }
    let mut parts: Vec<&str> = body.split(',').collect();
    if parts.len() == 1 && body.contains('-') { parts = body.split('-').collect(); }
    parts.iter().filter_map(|part| part.trim().parse::<i64>().ok()).collect()
}

fn parse_builtin_spec(name: &str) -> Option<BuiltinSpec> {
    let (base, args) = match name.split_once('(') {
        Some((base, _rest)) if name.ends_with(')') => (base, parse_builtin_args(&name[base.len()..])),
        Some(_) => return None,
        None => (name, Vec::new()),
    };
    let spec = match base {
        "integer" if args.is_empty() => BuiltinSpec::Int,
        "unsigned" if args.is_empty() => BuiltinSpec::Uint,
        "boolean" if args.is_empty() => BuiltinSpec::Bool,
        "uuid" | "guid" if args.is_empty() => BuiltinSpec::Uuid,
        "decimal" if args.is_empty() => BuiltinSpec::Float,
        "letters" if args.is_empty() => BuiltinSpec::Alpha,
        "alphanumeric" if args.is_empty() => BuiltinSpec::Alnum,
        "hexadecimal" if args.is_empty() => BuiltinSpec::Hex,
        "datetime" if args.is_empty() => BuiltinSpec::Datetime,
        "length" if args.len() == 1 => BuiltinSpec::Len(args[0]),
        "min_length" if args.len() == 1 => BuiltinSpec::MinLen(args[0]),
        "max_length" if args.len() == 1 => BuiltinSpec::MaxLen(args[0]),
        "between_length" if args.len() == 2 => BuiltinSpec::BetweenLen(args[0], args[1]),
        "minimum" if args.len() == 1 => BuiltinSpec::MinValue(args[0]),
        "maximum" if args.len() == 1 => BuiltinSpec::MaxValue(args[0]),
        "within" if args.len() == 2 => BuiltinSpec::RangeValue(args[0], args[1]),
        _ => return None,
    };
    Some(spec)
}

fn is_rfc3339_like(value: &str) -> bool {
    let bytes = value.as_bytes();
    let digit = |i: usize| bytes.get(i).is_some_and(u8::is_ascii_digit);
    let num2 = |i: usize| -> Option<i64> { value.get(i..i + 2)?.parse::<i64>().ok() };
    if bytes.len() < 10 || !digit(0) || !digit(1) || !digit(2) || !digit(3) || bytes[4] != b'-' || bytes[7] != b'-' { return false; }
    let Some(month) = num2(5) else { return false };
    let Some(day) = num2(8) else { return false };
    if !(1..=12).contains(&month) { return false; }
    let year: i64 = match value.get(0..4).and_then(|text| text.parse().ok()) { Some(year) => year, None => return false };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let max_day = match month { 1 | 3 | 5 | 7 | 8 | 10 | 12 => 31, 4 | 6 | 9 | 11 => 30, _ if leap => 29, _ => 28 };
    if day < 1 || day > max_day { return false; }
    if bytes.len() == 10 { return true; }
    if !(matches!(bytes[10], b'T' | b't' | b' ') && digit(11) && digit(13) && bytes.get(14) == Some(&b':')) { return false; }
    let Some(hour) = num2(11) else { return false };
    let Some(minute) = num2(14) else { return false };
    if hour > 23 || minute > 59 { return false; }
    let mut idx = 17;
    if bytes.get(idx) == Some(&b':') {
        if !(digit(18) && digit(19)) {
            return false;
        }
        match num2(18) {
            Some(second) if second <= 60 => idx = 20,
            _ => return false,
        }
    }
    match bytes.get(idx) {
        None => true,
        Some(b'Z' | b'z') => idx + 1 == bytes.len(),
        Some(b'+' | b'-') => {
            bytes.len() == idx + 6 && bytes[idx + 3] == b':' && digit(idx + 1) && digit(idx + 2) && digit(idx + 4) && digit(idx + 5)
        }
        Some(b'.') => {
            let tail = &value[idx + 1..];
            !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit())
        }
        _ => false,
    }
}


pub(super) fn eval_builtin(spec: BuiltinSpec, value: &str) -> bool {
    match spec {
        BuiltinSpec::Int => value.parse::<i64>().is_ok(),
        BuiltinSpec::Uint => value.parse::<u64>().is_ok(),
        BuiltinSpec::Bool => matches!(value, "true" | "false" | "True" | "False" | "TRUE" | "FALSE" | "t" | "T" | "f" | "F" | "1" | "0"),
        BuiltinSpec::Uuid => Uuid::parse_str(value).is_ok(),
        BuiltinSpec::Float => value.parse::<f64>().is_ok(),
        BuiltinSpec::Alpha => !value.is_empty() && value.chars().all(char::is_alphabetic),
        BuiltinSpec::Alnum => !value.is_empty() && value.chars().all(char::is_alphanumeric),
        BuiltinSpec::Hex => !value.is_empty() && value.bytes().all(|b| b.is_ascii_hexdigit()),
        BuiltinSpec::Datetime => is_rfc3339_like(value),
        BuiltinSpec::Len(n) => i64::try_from(value.chars().count()).unwrap_or(-1) == n,
        BuiltinSpec::MinLen(n) => i64::try_from(value.chars().count()).unwrap_or(0) >= n,
        BuiltinSpec::MaxLen(n) => i64::try_from(value.chars().count()).unwrap_or(i64::MAX) <= n,
        BuiltinSpec::BetweenLen(lo, hi) => {
            let count = i64::try_from(value.chars().count()).unwrap_or(-1);
            count >= lo && count <= hi
        }
        BuiltinSpec::MinValue(n) => value.parse::<i64>().is_ok_and(|v| v >= n),
        BuiltinSpec::MaxValue(n) => value.parse::<i64>().is_ok_and(|v| v <= n),
        BuiltinSpec::RangeValue(lo, hi) => value.parse::<i64>().is_ok_and(|v| v >= lo && v <= hi),
    }
}

/// Whether `name` names a built-in or registered constraint (combined specs joined by `&` require every part).
/// Splits a constraint term into base name and pattern arguments.
pub(super) fn split_constraint_args(part: &str) -> (&str, Vec<String>) {
    let Some(open) = part.find('(') else { return (part, Vec::new()) };
    if !part.ends_with(')') || open == 0 { return (part, Vec::new()); }
    let inner = &part[open + 1..part.len() - 1];
    if inner.trim().is_empty() { return (&part[..open], Vec::new()); }
    let mut raw_args: Vec<String> = Vec::new(); let mut current = String::new(); let mut quote: Option<char> = None;
    for ch in inner.chars() {
        match quote {
            Some(active) if ch == active => { quote = None; current.push(ch); }
            None if ch == '"' || ch == '\'' => { quote = Some(ch); current.push(ch); }
            None if ch == ',' => raw_args.push(std::mem::take(&mut current)),
            _ => current.push(ch),
        }
    } raw_args.push(current);
    let args = raw_args.iter().map(|arg| {
        let trimmed = arg.trim();
        let unquoted = trimmed.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(trimmed);
        let unquoted = unquoted.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')).unwrap_or(unquoted); String::from(unquoted)
    }).collect(); (&part[..open], args)
}

pub(super) fn preparse_spec(constraint: &str, registry: &ConstraintRegistry) -> Option<BuiltinSpec> {
    let (base, _args) = split_constraint_args(constraint);
    if registry.contains_key(base) || constraint.contains('&') { return None; }
    parse_builtin_spec(constraint)
}

pub(super) fn preparse_custom(constraint: &str, registry: &ConstraintRegistry) -> Option<ParsedCustom> {
    if constraint.contains('&') { return None; }
    let (base, args) = split_constraint_args(constraint);
    registry.contains_key(base).then(|| ParsedCustom { base: String::from(base), args: args.into() })
}

pub(super) fn constraint_known(name: &str, registry: &ConstraintRegistry) -> bool {
    name.split('&').all(|part| {
        let (base, _args) = split_constraint_args(part.trim()); registry.contains_key(base) || parse_builtin_spec(part.trim()).is_some()
    })
}

/// Evaluates a named constraint; registered win over built-ins (combined `&` specs require every part).
pub(super) fn constraint_allows(registry: &ConstraintRegistry, name: &str, value: &str) -> bool {
    name.split('&').all(|part| {
        let part = part.trim();
        let (base, args) = split_constraint_args(part);
        match registry.get(base) {
            Some(ConstraintPredicate::Simple(f)) => args.is_empty() && f(value), Some(ConstraintPredicate::WithArgs(f)) => f(value, &args),
            None => parse_builtin_spec(part).is_some_and(|spec| eval_builtin(spec, value)),
        }
    })
}

/// Parses one raw pattern segment into a [`Segment`].
pub(super) fn parse_segment(seg: &str) -> Segment {
    if let Some(rest) = seg.strip_prefix("**").map(|rest| (rest, true)).or_else(|| seg.strip_prefix('*').map(|rest| (rest, false))) {
        let (name, required) = rest;
        assert!(!name.contains('{'), "constraints are not supported on wildcard segments: {seg}");
        return if required {
            Segment::WildcardRequired(String::from(name))
        } else {
            Segment::Wildcard(String::from(name))
        };
    }
    if seg.contains(':') {
        let mut parts: Vec<SegmentPart> = Vec::new();
        let bytes = seg.as_bytes();
        let mut literal_start = 0_usize;
        let mut i = 0_usize;
        while i < bytes.len() {
            if bytes[i] == b':' {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                    end += 1;
                }
                if end > start {
                    if literal_start < i {
                        parts.push(SegmentPart::Literal(String::from(&seg[literal_start..i])));
                    }
                    let mut constraint = None;
                    let mut next = end;
                    if bytes.get(end) == Some(&b'{') {
                        match seg[end + 1..].find('}') {
                            Some(close) => {
                                constraint = Some(String::from(&seg[end + 1..end + 1 + close]));
                                next = end + 2 + close;
                            }
                            None => panic!("unclosed constraint in route segment: {seg}"),
                        }
                    }
                    parts.push(SegmentPart::Capture {
                        name: String::from(&seg[start..end]),
                        constraint,
                        spec: None,
                        custom: None,
                    });
                    i = next;
                    literal_start = next;
                    continue;
                }
            }
            i += 1;
        }
        if literal_start < seg.len() {
            parts.push(SegmentPart::Literal(String::from(&seg[literal_start..])));
        }
        for pair in parts.windows(2) {
            assert!(
                !(matches!(pair[0], SegmentPart::Capture { .. }) && matches!(pair[1], SegmentPart::Capture { .. })),
                "adjacent captures need a literal separator in segment: {seg}"
            );
        }
        if parts.len() == 1
            && let SegmentPart::Capture { name, constraint, spec, custom } = &parts[0]
        {
            return match constraint {
                Some(c) => Segment::Constrained { name: name.clone(), constraint: c.clone(), spec: *spec, custom: custom.clone() },
                None => Segment::Param(name.clone()),
            };
        }
        return Segment::Mixed(parts);
    }
    Segment::Exact(String::from(seg))
}

/// Parses a full pattern into concrete segment lists, expanding optional
/// whole-segment params (`:name~`) and wildcards (`*name~`) by presence.
/// At most six optional segments are accepted per pattern.
pub(super) fn parse_pattern_expansions(pattern: &str, registry: &ConstraintRegistry) -> Vec<Vec<Segment>> {
    let raws = split_path(pattern);
    let mut optionals = 0_usize;
    let mut parsed: Vec<(Segment, bool)> = Vec::with_capacity(raws.len());
    for raw in &raws {
        let (base, optional) = match raw.strip_suffix('~') {
            Some(stripped) if (stripped.starts_with(':') || stripped.starts_with('*')) && stripped.len() > 1 => {
                optionals += 1;
                (stripped, true)
            }
            _ => (*raw, false),
        };
        let mut segment = parse_segment(base);
        match &mut segment {
            Segment::Constrained { constraint, spec, custom, .. } => {
                *spec = preparse_spec(constraint, registry);
                *custom = preparse_custom(constraint, registry);
            }
            Segment::Mixed(parts) => {
                for part in parts.iter_mut() {
                    if let SegmentPart::Capture { constraint: Some(c), spec, custom, .. } = part {
                        *spec = preparse_spec(c, registry);
                        *custom = preparse_custom(c, registry);
                    }
                }
            }
            _ => {}
        }
        for part_seg in [&segment] {
            match part_seg {
                Segment::Constrained { constraint, .. } => {
                    assert!(constraint_known(constraint, registry), "unknown route constraint: {constraint}");
                }
                Segment::Mixed(parts) => {
                    for part in parts {
                        if let SegmentPart::Capture { constraint: Some(c), .. } = part {
                            assert!(constraint_known(c, registry), "unknown route constraint: {c}");
                        }
                    }
                }
                _ => {}
            }
        }
        parsed.push((segment, optional));
    }
    assert!(optionals <= 6, "at most 6 optional segments per route pattern");
    let mut seen_names: Vec<String> = Vec::new();
    for (segment, _optional) in &parsed {
        macro_rules! note_name {
            ($name:expr) => {{
                let captured: &str = $name;
                assert!(!seen_names.iter().any(|seen| seen == captured), "duplicate capture name in route pattern: {captured}");
                seen_names.push(String::from(captured));
            }};
        }
        match segment {
            Segment::Param(name) | Segment::Constrained { name, .. } => { note_name!(name) }
            Segment::Wildcard(name) | Segment::WildcardRequired(name) => { if !name.is_empty() { note_name!(name); } }
            Segment::Mixed(parts) => for part in parts { if let SegmentPart::Capture { name, .. } = part { note_name!(name); } }
            Segment::Exact(_) => {}
        }
    }
    let mut variants: Vec<Vec<Segment>> = vec![Vec::new()];
    for (segment, optional) in parsed {
        let mut next: Vec<Vec<Segment>> = Vec::with_capacity(variants.len() * if optional { 2 } else { 1 });
        for variant in &variants {
            let mut with_seg = variant.clone();
            with_seg.push(segment.clone());
            next.push(with_seg);
            if optional {
                next.push(variant.clone());
            }
        }
        variants = next;
    }
    variants
}

/// Matches mixed parts against one decoded segment, returning captures as
/// `(name, value, constraint)` triples. Captures end at the following
/// literal with backtracking when several parses are possible.
pub(super) fn match_mixed(
    parts: &[SegmentPart],
    text: &str,
    options: &MatchOptions<'_>,
) -> Option<MixedCaptures> {
    fn slice_starts_with(haystack: &str, needle: &str, options: &MatchOptions<'_>) -> bool {
        if options.insensitive {
            haystack
                .chars()
                .zip(needle.chars())
                .take_while(|(a, b)| a.to_lowercase().eq(b.to_lowercase()))
                .count()
                == needle.chars().count()
        } else {
            haystack.starts_with(needle)
        }
    }

    fn find_from(haystack: &str, needle: &str, options: &MatchOptions<'_>) -> Option<usize> {
        if !options.insensitive {
            return haystack.find(needle);
        }
        let mut start = 0_usize;
        while start < haystack.len() {
            if slice_starts_with(&haystack[start..], needle, options) {
                return Some(start);
            }
            start += haystack[start..].chars().next().map_or(1, char::len_utf8);
        }
        None
    }

    fn go(
        parts: &[SegmentPart],
        text: &str,
        pos: usize,
        options: &MatchOptions<'_>,
        out: &mut MixedCaptures,
    ) -> bool {
        let Some((part, rest)) = parts.split_first() else {
            return pos == text.len();
        };
        match part {
            SegmentPart::Literal(lit) => {
                slice_starts_with(&text[pos..], lit, options) && go(rest, text, pos + lit.len(), options, out)
            }
            SegmentPart::Capture { name, constraint, spec, custom } => {
                let mut search_from = pos;
                loop {
                    let end = match rest.first() {
                        Some(SegmentPart::Literal(next)) => {
                            let Some(found) = find_from(&text[search_from..], next, options) else {
                                return false;
                            };
                            search_from + found
                        }
                        _ => text.len(),
                    };
                    if end > pos {
                        out.push((name.clone(), String::from(&text[pos..end]), constraint.clone(), *spec, custom.clone()));
                        if go(rest, text, end, options, out) {
                            return true;
                        }
                        out.pop();
                    }
                    match rest.first() {
                        Some(SegmentPart::Literal(next)) if end < text.len() => {
                            search_from = end + text[end..].chars().next().map_or(1, char::len_utf8);
                            if search_from > text.len() {
                                return false;
                            }
                        }
                        _ => return false,
                    }
                }
            }
        }
    }

    let mut captures = Vec::new();
    go(parts, text, 0, options, &mut captures).then_some(captures)
}

pub(super) fn split_pattern_segments(pattern: &str) -> Vec<&str> {
    pattern.trim_matches('/').split('/').filter(|s| !s.is_empty()).collect()
}

/// Splits a pattern or path into non-empty raw `/`-separated segments.
pub(super) fn split_path(path: &str) -> Vec<&str> {
    split_pattern_segments(path)
}
