//! W3C `tracestate` and `baggage` header value types.

use super::text::{valid_baggage_key, valid_baggage_value, valid_tracestate_key, valid_tracestate_value};

/// Maximum number of members in a W3C `tracestate` header.
pub const TRACESTATE_MAX_ENTRIES: usize = 32;

/// Maximum byte length of a W3C `tracestate` header.
pub const TRACESTATE_MAX_LEN: usize = 512;

/// Maximum byte length of a single `tracestate` value.
pub const TRACESTATE_MAX_VALUE_LEN: usize = 256;

/// Validated, borrowed view of a W3C `tracestate` header.
///
/// Parsing keeps the original slice, so no heap allocation or dependency is
/// needed. Duplicate keys are rejected to keep lookup deterministic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TraceState<'a> {
    raw: &'a str,
    count: usize,
}

impl<'a> TraceState<'a> {
    /// Validates a `tracestate` header, returning `None` when malformed.
    ///
    /// An empty header represents a valid empty state. Keys are case-sensitive.
    #[must_use]
    pub fn parse(header: &'a str) -> Option<Self> {
        if header.len() > TRACESTATE_MAX_LEN {
            return None;
        }
        let mut count = 0_usize;
        let mut seen = [None; TRACESTATE_MAX_ENTRIES];
        for member in header.split(',') {
            let member = member.trim();
            if member.is_empty() && header.is_empty() {
                continue;
            }
            let (key, value) = member.split_once('=')?;
            if !valid_tracestate_key(key) || !valid_tracestate_value(value) {
                return None;
            }
            if seen[..count].contains(&Some(key)) || count == TRACESTATE_MAX_ENTRIES {
                return None;
            }
            seen[count] = Some(key);
            count += 1;
        }
        Some(Self { raw: header, count })
    }

    /// Returns the value for `key`, or `None` when the key is absent.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&'a str> {
        self.raw
            .split(',')
            .filter_map(|member| member.trim().split_once('='))
            .find(|(candidate, _)| *candidate == key)
            .map(|(_, value)| value)
    }

    /// Returns the number of validated members.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns whether the state has no members.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Returns the original header text.
    #[must_use]
    pub const fn as_str(&self) -> &'a str {
        self.raw
    }
}

/// Maximum number of members in a W3C `baggage` header.
pub const BAGGAGE_MAX_ENTRIES: usize = 64;

/// Maximum byte length of a W3C `baggage` header.
pub const BAGGAGE_MAX_LEN: usize = 4_096;

/// Maximum byte length of one `baggage` key.
pub const BAGGAGE_MAX_KEY_LEN: usize = 128;

/// Maximum byte length of one `baggage` value.
pub const BAGGAGE_MAX_VALUE_LEN: usize = 512;

/// Validated, borrowed view of a W3C `baggage` header.
///
/// Members are `key=value` with optional `;property` suffixes; the raw slice
/// is preserved for verbatim forwarding and duplicate keys are rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Baggage<'a> {
    raw: &'a str,
    count: usize,
}

impl<'a> Baggage<'a> {
    /// Validates a `baggage` header, returning `None` when malformed.
    ///
    /// An empty header represents a valid empty baggage. Keys are exact.
    #[must_use]
    pub fn parse(header: &'a str) -> Option<Self> {
        if header.len() > BAGGAGE_MAX_LEN {
            return None;
        }
        let mut count = 0_usize;
        let mut seen = [None; BAGGAGE_MAX_ENTRIES];
        for member in header.split(',') {
            let member = member.trim();
            if member.is_empty() && header.is_empty() {
                continue;
            }
            let (key, rest) = member.split_once('=')?;
            if !valid_baggage_key(key) {
                return None;
            }
            let mut parts = rest.split(';');
            let value = parts.next()?;
            if !valid_baggage_value(value) {
                return None;
            }
            for property in parts {
                let property = property.trim();
                let valid_property = match property.split_once('=') {
                    Some((name, property_value)) => {
                        valid_baggage_key(name.trim()) && valid_baggage_value(property_value.trim())
                    }
                    None => valid_baggage_key(property),
                };
                if !valid_property {
                    return None;
                }
            }
            if seen[..count].contains(&Some(key)) || count == BAGGAGE_MAX_ENTRIES {
                return None;
            }
            seen[count] = Some(key);
            count += 1;
        }
        Some(Self { raw: header, count })
    }

    /// Returns the value (without properties) for `key`, if present.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&'a str> {
        self.entries().find(|(candidate, _)| *candidate == key).map(|(_, value)| value)
    }

    /// Iterates `(key, value)` pairs; values exclude `;property` suffixes.
    pub fn entries(&self) -> impl Iterator<Item = (&'a str, &'a str)> {
        self.raw.split(',').filter_map(|member| {
            let member = member.trim();
            let (key, rest) = member.split_once('=')?;
            let value = rest.split(';').next()?;
            let key = key.trim();
            let value = value.trim();
            (!key.is_empty() && !value.is_empty()).then_some((key, value))
        })
    }

    /// Returns the number of validated members.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns whether the header holds no members.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Returns the original header text.
    #[must_use]
    pub const fn as_str(&self) -> &'a str {
        self.raw
    }
}
