//! Alloc-backed enriched span record supporting arbitrary attributes,
//! UTF-8 boundary truncation, span events, and span links (`#![no_std]` + `alloc`).

use alloc::string::String;
use alloc::vec::Vec;

use super::{SpanKind, TraceContext};

/// Default caps applied to [`RichSpanRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RichSpanLimits {
    /// Maximum attributes retained per span (default `128`).
    pub max_attributes: usize,
    /// Maximum UTF-8 bytes retained per string attribute value (default `4096`).
    pub max_attr_value_bytes: usize,
    /// Maximum events retained per span (default `128`).
    pub max_events: usize,
    /// Maximum links retained per span (default `128`).
    pub max_links: usize,
}

impl Default for RichSpanLimits {
    fn default() -> Self {
        Self {
            max_attributes: 128,
            max_attr_value_bytes: 4_096,
            max_events: 128,
            max_links: 128,
        }
    }
}

/// Typed value carried by an attribute on a [`RichSpanRecord`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RichSpanAttrValue {
    /// UTF-8 string value (truncated at a valid char boundary).
    Text(String),
    /// Signed 64-bit integer.
    Integer(i64),
    /// Boolean value.
    Bool(bool),
    /// IEEE 754 `f64` bit representation.
    FloatBits(u64),
}

/// Single key-value attribute on a [`RichSpanRecord`] or [`SpanEvent`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RichSpanAttribute {
    /// Attribute key.
    pub key: String,
    /// Attribute value.
    pub value: RichSpanAttrValue,
}

/// Timestamped event recorded during a span's lifetime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpanEvent {
    /// Event name.
    pub name: String,
    /// Event instant in unix nanoseconds.
    pub time_unix_nano: u64,
    /// Bounded event attributes.
    pub attributes: Vec<RichSpanAttribute>,
}

/// Causal link from this span to another trace/span context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpanLink {
    /// Linked trace and span identifiers.
    pub context: TraceContext,
    /// Optional W3C `tracestate` carried by the linked context.
    pub trace_state: Option<String>,
    /// Bounded link attributes.
    pub attributes: Vec<RichSpanAttribute>,
}

/// Truncates `text` to at most `max_bytes` without splitting a UTF-8 codepoint.
#[must_use]
pub fn truncate_utf8_floor(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Enriched alloc-backed span record with bounded attributes, events, links,
/// and dropped-item counters for OTLP export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RichSpanRecord {
    /// Trace and span identity.
    pub context: TraceContext,
    /// Optional parent span identifier.
    pub parent_span_id: Option<[u8; 8]>,
    /// W3C trace flags octet (e.g., `0x01` sampled, `0x02` random).
    pub trace_flags: u8,
    /// OTLP span kind.
    pub kind: SpanKind,
    /// Span name.
    pub name: String,
    /// Start instant in unix nanoseconds.
    pub start_unix_nano: u64,
    /// End instant in unix nanoseconds.
    pub end_unix_nano: u64,
    /// Terminal HTTP-like status class.
    pub status: u16,
    /// Bounded attributes (in-place key upsert).
    pub attributes: Vec<RichSpanAttribute>,
    /// Bounded span events.
    pub events: Vec<SpanEvent>,
    /// Bounded span links.
    pub links: Vec<SpanLink>,
    /// Number of attributes dropped after hitting `limits.max_attributes`.
    pub dropped_attributes: u32,
    /// Number of events dropped after hitting `limits.max_events`.
    pub dropped_events: u32,
    /// Number of links dropped after hitting `limits.max_links`.
    pub dropped_links: u32,
    /// Configured resource caps for this span record.
    pub limits: RichSpanLimits,
}

impl RichSpanRecord {
    /// Creates a new rich span record under `limits`.
    #[must_use]
    pub fn new(
        context: TraceContext,
        name: impl Into<String>,
        kind: SpanKind,
        start_unix_nano: u64,
        end_unix_nano: u64,
        limits: RichSpanLimits,
    ) -> Self {
        Self {
            context,
            parent_span_id: None,
            trace_flags: 0,
            kind,
            name: name.into(),
            start_unix_nano,
            end_unix_nano,
            status: 0,
            attributes: Vec::new(),
            events: Vec::new(),
            links: Vec::new(),
            dropped_attributes: 0,
            dropped_events: 0,
            dropped_links: 0,
            limits,
        }
    }

    /// Upserts an attribute by key, truncating string values at UTF-8 char boundaries
    /// and counting drops beyond `limits.max_attributes`.
    pub fn set_attribute(&mut self, key: impl Into<String>, value: RichSpanAttrValue) {
        let key = key.into();
        if key.is_empty() {
            return;
        }
        let normalized = match value {
            RichSpanAttrValue::Text(s) => {
                let kept = truncate_utf8_floor(&s, self.limits.max_attr_value_bytes);
                RichSpanAttrValue::Text(String::from(kept))
            }
            other => other,
        };
        if let Some(slot) = self.attributes.iter_mut().find(|a| a.key == key) {
            slot.value = normalized;
            return;
        }
        if self.attributes.len() >= self.limits.max_attributes {
            self.dropped_attributes = self.dropped_attributes.saturating_add(1);
            return;
        }
        self.attributes.push(RichSpanAttribute { key, value: normalized });
    }

    /// Appends a timestamped event if within `limits.max_events`.
    pub fn add_event(&mut self, event: SpanEvent) {
        if self.events.len() >= self.limits.max_events {
            self.dropped_events = self.dropped_events.saturating_add(1);
            return;
        }
        self.events.push(event);
    }

    /// Appends a causal span link if within `limits.max_links`.
    pub fn add_link(&mut self, link: SpanLink) {
        if self.links.len() >= self.limits.max_links {
            self.dropped_links = self.dropped_links.saturating_add(1);
            return;
        }
        self.links.push(link);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncates_utf8_at_char_boundary_upserts_keys_and_counts_drops() {
        assert_eq!(truncate_utf8_floor("a🚀b", 2), "a");
        assert_eq!(truncate_utf8_floor("a🚀b", 5), "a🚀");

        let limits = RichSpanLimits {
            max_attributes: 2,
            max_attr_value_bytes: 5,
            max_events: 1,
            max_links: 1,
        };
        let mut span = RichSpanRecord::new(
            TraceContext { trace_id: [1; 16], span_id: [2; 8] },
            "GET /items",
            SpanKind::Server,
            10,
            20,
            limits,
        );
        span.set_attribute("k1", RichSpanAttrValue::Text(String::from("a🚀b")));
        span.set_attribute("k1", RichSpanAttrValue::Bool(true));
        span.set_attribute("k2", RichSpanAttrValue::FloatBits(1.5_f64.to_bits()));
        span.set_attribute("k3", RichSpanAttrValue::Integer(9));
        assert_eq!(span.attributes.len(), 2);
        assert_eq!(span.attributes[0].value, RichSpanAttrValue::Bool(true));
        assert_eq!(span.dropped_attributes, 1);

        span.add_event(SpanEvent { name: String::from("e1"), time_unix_nano: 12, attributes: Vec::new() });
        span.add_event(SpanEvent { name: String::from("e2"), time_unix_nano: 13, attributes: Vec::new() });
        assert_eq!(span.events.len(), 1);
        assert_eq!(span.dropped_events, 1);

        span.add_link(SpanLink {
            context: TraceContext { trace_id: [9; 16], span_id: [8; 8] },
            trace_state: None,
            attributes: Vec::new(),
        });
        span.add_link(SpanLink {
            context: TraceContext { trace_id: [7; 16], span_id: [6; 8] },
            trace_state: None,
            attributes: Vec::new(),
        });
        assert_eq!(span.links.len(), 1);
        assert_eq!(span.dropped_links, 1);
    }
}
