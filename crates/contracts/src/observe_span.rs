//! Finished-span record handed to a [`SpanExporter`](super::SpanExporter).
//!
//! The record stays `Copy` and allocation-free so it fits the bounded
//! batch channel and tier-0 contracts without an `alloc` requirement:
//! the name is a static low-cardinality label and attributes live in a
//! fixed closed array.

use super::TraceContext;

/// Maximum number of attributes stored on one [`FinishedSpan`].
pub const FINISHED_SPAN_MAX_ATTRIBUTES: usize = 4;

/// OTLP span kind (`0` unspecified through `5` consumer).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
#[repr(u8)]
pub enum SpanKind {
    /// Unspecified (`0`).
    #[default]
    Unspecified = 0,
    /// Internal operation (`1`).
    Internal = 1,
    /// Inbound server request (`2`).
    Server = 2,
    /// Outbound client request (`3`).
    Client = 3,
    /// Message producer (`4`).
    Producer = 4,
    /// Message consumer (`5`).
    Consumer = 5,
}

impl SpanKind {
    /// Returns the numeric OTLP span kind code (`0..=5`).
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Unspecified => 0,
            Self::Internal => 1,
            Self::Server => 2,
            Self::Client => 3,
            Self::Producer => 4,
            Self::Consumer => 5,
        }
    }
}

/// Closed value of one [`FinishedSpanAttribute`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FinishedSpanAttributeValue {
    /// Static text value.
    Text(&'static str),
    /// Integer value.
    Integer(i64),
    /// Boolean value.
    Bool(bool),
    /// IEEE 754 `f64` bit pattern.
    FloatBits(u64),
}

/// One key-value attribute carried by a [`FinishedSpan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FinishedSpanAttribute {
    /// Attribute key; an empty key marks an unused slot.
    pub key: &'static str,
    /// Attribute value.
    pub value: FinishedSpanAttributeValue,
}

const EMPTY_ATTRIBUTE: FinishedSpanAttribute =
    FinishedSpanAttribute { key: "", value: FinishedSpanAttributeValue::Text("") };

/// One finished span handed to a [`SpanExporter`](super::SpanExporter).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FinishedSpan {
    /// Identity of the trace the span belongs to.
    pub context: TraceContext,
    /// Span identifier of the parent span, when opened from an inbound context.
    pub parent_span_id: Option<[u8; 8]>,
    /// Low-cardinality span name (a route template or method token, never a raw path).
    pub name: &'static str,
    /// Span start instant in unix nanoseconds.
    pub start_unix_nano: u64,
    /// Span end instant in unix nanoseconds.
    pub end_unix_nano: u64,
    /// Observed duration in milliseconds, derived from the instants by [`Self::new`].
    pub duration_ms: u64,
    /// Terminal HTTP-like status class of the span.
    pub status: u16,
    /// OTLP span kind (defaults to [`SpanKind::Unspecified`]).
    pub kind: SpanKind,
    /// W3C trace flags octet (e.g., `0x01` sampled, `0x02` random).
    pub trace_flags: u8,
    /// Closed attributes in insertion order; empty-key slots are unused.
    pub attributes: [FinishedSpanAttribute; FINISHED_SPAN_MAX_ATTRIBUTES],
}

impl FinishedSpan {
    /// Creates a root span from its instants, deriving the duration in milliseconds.
    #[must_use]
    pub const fn new(
        context: TraceContext,
        name: &'static str,
        start_unix_nano: u64,
        end_unix_nano: u64,
        status: u16,
    ) -> Self {
        Self {
            context,
            parent_span_id: None,
            name,
            start_unix_nano,
            end_unix_nano,
            duration_ms: end_unix_nano.saturating_sub(start_unix_nano) / 1_000_000,
            status,
            kind: SpanKind::Unspecified,
            trace_flags: 0,
            attributes: [EMPTY_ATTRIBUTE; FINISHED_SPAN_MAX_ATTRIBUTES],
        }
    }

    /// Creates a child span of `parent` continuing its trace.
    ///
    /// The child span id is derived deterministically from `seed`
    /// (zero maps to the single low bit) and the parent link points at
    /// `parent.span_id`. The seed must be unique per span within the
    /// trace; a repeated seed repeats the span id.
    #[must_use]
    pub const fn child(
        parent: &TraceContext,
        name: &'static str,
        start_unix_nano: u64,
        end_unix_nano: u64,
        status: u16,
        seed: u64,
    ) -> Self {
        let span_id = if seed == 0 { [1, 0, 0, 0, 0, 0, 0, 0] } else { seed.to_le_bytes() };
        Self::new(
            TraceContext { trace_id: parent.trace_id, span_id },
            name,
            start_unix_nano,
            end_unix_nano,
            status,
        )
        .with_parent_span_id(parent.span_id)
    }

    /// Returns the span linked to the parent span `parent_span_id`.
    #[must_use]
    pub const fn with_parent_span_id(mut self, parent_span_id: [u8; 8]) -> Self {
        self.parent_span_id = Some(parent_span_id);
        self
    }

    /// Sets the OTLP [`SpanKind`] on this finished span.
    #[must_use]
    pub const fn with_kind(mut self, kind: SpanKind) -> Self {
        self.kind = kind;
        self
    }

    /// Sets the W3C trace flags octet on this finished span.
    #[must_use]
    pub const fn with_trace_flags(mut self, flags: u8) -> Self {
        self.trace_flags = flags;
        self
    }

    /// Returns the span with one more attribute appended.
    ///
    /// The addition is ignored when `key` is empty or every slot is taken,
    /// keeping the fixed array allocation-free.
    #[must_use]
    pub fn with_attribute(
        mut self,
        key: &'static str,
        value: FinishedSpanAttributeValue,
    ) -> Self {
        if key.is_empty() {
            return self;
        }
        for slot in &mut self.attributes {
            if slot.key.is_empty() {
                slot.key = key;
                slot.value = value;
                break;
            }
        }
        self
    }
}

impl Default for FinishedSpan {
    fn default() -> Self {
        Self::new(
            TraceContext { trace_id: [0; 16], span_id: [0; 8] },
            "",
            0,
            0,
            0,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{
        FINISHED_SPAN_MAX_ATTRIBUTES, FinishedSpan, FinishedSpanAttributeValue,
    };
    use crate::observe::TraceContext;

    #[test]
    fn constructor_derives_duration_and_defaults_to_root() {
        let context = TraceContext { trace_id: [1; 16], span_id: [2; 8] };
        let span = FinishedSpan::new(context, "GET /orders", 1_000_000, 4_500_000, 200);
        assert_eq!(span.duration_ms, 3, "3.5ms truncates to 3ms: {span:?}");
        assert_eq!(span.parent_span_id, None, "root span has no parent");
        assert_eq!(span.name, "GET /orders", "name kept");
        let inverted = FinishedSpan::new(context, "x", 9, 2, 500);
        assert_eq!(inverted.duration_ms, 0, "end before start saturates to zero");
    }

    #[test]
    fn child_continues_the_parent_trace_with_a_seeded_span_id() {
        let parent = TraceContext { trace_id: [9; 16], span_id: [3; 8] };
        let child = FinishedSpan::child(&parent, "handler.work", 10, 2_000_010, 201, 7);
        assert_eq!(child.context.trace_id, [9; 16], "same trace as the parent");
        assert_eq!(child.context.span_id, 7_u64.to_le_bytes(), "span id derives from the seed");
        assert_eq!(child.parent_span_id, Some([3; 8]), "parent link kept");
        assert_eq!(child.duration_ms, 2, "duration derived from instants");
        let zero_seed = FinishedSpan::child(&parent, "x", 0, 0, 200, 0);
        assert_eq!(zero_seed.context.span_id, [1, 0, 0, 0, 0, 0, 0, 0], "zero seed never yields a zero span id");
    }

    #[test]
    fn parent_and_attributes_attach_within_the_closed_capacity() {
        let context = TraceContext { trace_id: [1; 16], span_id: [2; 8] };
        let mut span = FinishedSpan::new(context, "POST", 0, 1_000_000, 201)
            .with_parent_span_id([7; 8])
            .with_attribute("http.method", FinishedSpanAttributeValue::Text("POST"))
            .with_attribute("", FinishedSpanAttributeValue::Integer(1))
            .with_attribute("http.status_code", FinishedSpanAttributeValue::Integer(201));
        for index in 0..FINISHED_SPAN_MAX_ATTRIBUTES {
            span = span.with_attribute(
                "overflow",
                FinishedSpanAttributeValue::Integer(i64::try_from(index).expect("small index")),
            );
        }
        assert_eq!(span.parent_span_id, Some([7; 8]), "parent kept");
        let keys: [&str; FINISHED_SPAN_MAX_ATTRIBUTES] =
            core::array::from_fn(|index| span.attributes[index].key);
        assert_eq!(
            keys,
            ["http.method", "http.status_code", "overflow", "overflow"],
            "empty key ignored, further additions saturate: {keys:?}"
        );
        assert_eq!(FinishedSpan::default().status, 0, "default span is the empty span");
    }
}
