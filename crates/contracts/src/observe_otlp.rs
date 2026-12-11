//! Concrete span exporter rendering the standard OTLP/JSON trace shape.
//!
//! Each accepted batch becomes one compact JSON document handed to the
//! consumer's [`LogSink`](crate::LogSink), which owns the transport
//! (file, console, or an HTTP collector client in the consumer binary).
//! The core links no telemetry SDK and performs no I/O: without an
//! exporter configured, behavior and cost are unchanged. Name, start
//! and end instants, parent link, and closed attributes render from
//! the [`FinishedSpan`] fields; spans built with zero instants render
//! zero times, and the `duration_ms` attribute preserves elapsed time
//! as data, not position.
//! Only error spans carry an explicit OTLP status (`2`); successful
//! spans stay unset (`0`), matching SDKs that never set a status.

use alloc::string::{String, ToString};
use alloc::sync::Arc;

use crate::LogSink;
use crate::error::DomainError;

use super::{
    ExportOutcome, FinishedSpan, FinishedSpanAttributeValue, SpanExporter, TraceState,
};

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Exports finished-span batches as OTLP/JSON documents to a log sink.
#[derive(Clone)]
pub struct OtlpJsonSpanExporter {
    sink: Arc<dyn LogSink>,
}

impl core::fmt::Debug for OtlpJsonSpanExporter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OtlpJsonSpanExporter").finish_non_exhaustive()
    }
}

impl OtlpJsonSpanExporter {
    /// Creates an exporter writing each batch document to `sink`.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::sync::Arc;
    ///
    /// use orion_contracts::LogSink;
    /// use orion_contracts::observe::{
    ///     FinishedSpan, OtlpJsonSpanExporter, SpanExporter, TraceContext,
    /// };
    ///
    /// struct Discard;
    ///
    /// impl LogSink for Discard {
    ///     fn emit(&self, _line: &str) {}
    /// }
    ///
    /// let exporter = OtlpJsonSpanExporter::new(Arc::new(Discard));
    /// let span = FinishedSpan::new(
    ///     TraceContext { trace_id: [1; 16], span_id: [2; 8] },
    ///     "example",
    ///     1_000_000,
    ///     4_000_000,
    ///     200,
    /// );
    /// assert!(exporter.export(&[span], None).is_ok());
    /// ```
    #[must_use]
    pub fn new(sink: Arc<dyn LogSink>) -> Self {
        Self { sink }
    }
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<OtlpJsonSpanExporter>();
};

impl SpanExporter for OtlpJsonSpanExporter {
    /// Emits one OTLP/JSON document for a non-empty batch.
    ///
    /// # Errors
    ///
    /// Never fails: emission is best-effort through the sink, matching
    /// the [`LogSink`] contract.
    ///
    /// # Panics
    ///
    /// Panics only if the consumer sink panics, which the [`LogSink`]
    /// contract forbids.
    fn export(
        &self,
        spans: &[FinishedSpan],
        state: Option<&TraceState<'_>>,
    ) -> Result<ExportOutcome, DomainError> {
        if spans.is_empty() {
            return Ok(ExportOutcome::Accepted);
        }
        self.sink.emit(&render_batch(spans, state));
        Ok(ExportOutcome::Accepted)
    }
}

/// Renders one batch as a compact OTLP/JSON `resourceSpans` document.
fn render_batch(spans: &[FinishedSpan], state: Option<&TraceState<'_>>) -> String {
    let mut out = String::from(
        "{\"resourceSpans\":[{\"resource\":{\"attributes\":[]},\"scopeSpans\":[{\"scope\":{\"name\":\"orion\"},\"spans\":[",
    );
    let tracestate = state.map(TraceState::as_str).filter(|value| !value.is_empty());
    for (index, span) in spans.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str("{\"traceId\":\"");
        push_hex(&mut out, &span.context.trace_id);
        out.push_str("\",\"spanId\":\"");
        push_hex(&mut out, &span.context.span_id);
        out.push_str("\",\"name\":\"");
        push_escaped(&mut out, span.name);
        out.push_str("\",\"startTimeUnixNano\":\"");
        out.push_str(&span.start_unix_nano.to_string());
        out.push_str("\",\"endTimeUnixNano\":\"");
        out.push_str(&span.end_unix_nano.to_string());
        out.push('"');
        if let Some(parent) = span.parent_span_id {
            out.push_str(",\"parentSpanId\":\"");
            push_hex(&mut out, &parent);
            out.push('"');
        }
        out.push_str(",\"attributes\":[{\"key\":\"duration_ms\",\"value\":{\"intValue\":\"");
        out.push_str(&span.duration_ms.to_string());
        out.push_str("\"}}");
        for attribute in &span.attributes {
            if attribute.key.is_empty() {
                continue;
            }
            out.push_str(",{\"key\":\"");
            push_escaped(&mut out, attribute.key);
            out.push_str("\",\"value\":{");
            match attribute.value {
                FinishedSpanAttributeValue::Text(text) => {
                    out.push_str("\"stringValue\":\"");
                    push_escaped(&mut out, text);
                    out.push('"');
                }
                FinishedSpanAttributeValue::Integer(value) => {
                    out.push_str("\"intValue\":\"");
                    out.push_str(&value.to_string());
                    out.push('"');
                }
            }
            out.push_str("}}");
        }
        out.push(']');
        if let Some(value) = tracestate {
            out.push_str(",\"traceState\":\"");
            push_escaped(&mut out, value);
            out.push('"');
        }
        out.push_str(",\"status\":{\"code\":");
        out.push(char::from(HEX[usize::from(status_code(span.status))]));
        out.push_str("}}");
    }
    out.push_str("]}]}]}");
    out
}

/// Maps an HTTP-like status to an OTLP status code digit (`0` unset, `2` error).
const fn status_code(status: u16) -> u8 {
    if status >= 400 { 2 } else { 0 }
}

fn push_hex(out: &mut String, bytes: &[u8]) {
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
}

fn push_escaped(out: &mut String, value: &str) {
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                out.push_str("\\u00");
                push_hex(out, &[u8::try_from(u32::from(c)).unwrap_or(0)]);
            }
            c => out.push(c),
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::sync::Arc;

    use crate::context::PortableAtomicU64;
    use crate::error::DomainError;
    use crate::observe::{ExportOutcome, FinishedSpan, SpanExporter, TraceContext, TraceState};

    use super::{OtlpJsonSpanExporter, LogSink, render_batch, status_code};

    #[derive(Debug)]
    struct CountingSink {
        emissions: Arc<PortableAtomicU64>,
    }

    impl LogSink for CountingSink {
        fn emit(&self, _line: &str) {
            self.emissions.fetch_add(1);
        }
    }

    fn span(status: u16, duration_ms: u64) -> FinishedSpan {
        FinishedSpan::new(
            TraceContext {
                trace_id: [0x4b, 0xf9, 0x2f, 0x35, 0x77, 0xb3, 0x4d, 0xa6, 0xa0, 0x3c, 0xe6, 0x71, 0x2d, 0xec, 0x74, 0x73],
                span_id: [0x00, 0xf0, 0x67, 0xaa, 0x0b, 0xa9, 0x02, 0xb7],
            },
            "test",
            0,
            duration_ms * 1_000_000,
            status,
        )
    }

    #[test]
    fn renders_exact_otlp_json_for_one_span() {
        let rendered = render_batch(&[span(500, 7)], None);
        assert_eq!(
            rendered,
            "{\"resourceSpans\":[{\"resource\":{\"attributes\":[]},\"scopeSpans\":[{\"scope\":{\"name\":\"orion\"},\"spans\":[{\"traceId\":\"4bf92f3577b34da6a03ce6712dec7473\",\"spanId\":\"00f067aa0ba902b7\",\"name\":\"test\",\"startTimeUnixNano\":\"0\",\"endTimeUnixNano\":\"7000000\",\"attributes\":[{\"key\":\"duration_ms\",\"value\":{\"intValue\":\"7\"}}],\"status\":{\"code\":2}}]}]}]}"
        );
    }

    #[test]
    fn status_mapping_and_multi_span_batch() {
        assert_eq!(status_code(200), 0);
        assert_eq!(status_code(404), 2);
        assert_eq!(status_code(500), 2);
        let rendered = render_batch(&[span(200, 1), span(503, 2)], None);
        assert_eq!(rendered.matches("\"traceId\"").count(), 2, "both spans rendered: {rendered}");
        assert!(rendered.contains("\"code\":0"), "success unset: {rendered}");
        assert!(rendered.contains("\"code\":2"), "error code: {rendered}");
        assert_eq!(status_code(399), 0, "399 stays unset");
        assert_eq!(status_code(400), 2, "400 becomes error");
    }

    #[test]
    fn multi_span_batch_renders_separator_and_tracestate() {
        let state = TraceState::parse("vendor=v").expect("valid tracestate");
        let rendered = render_batch(&[span(200, 1), span(503, 2)], Some(&state));
        assert_eq!(
            rendered,
            "{\"resourceSpans\":[{\"resource\":{\"attributes\":[]},\"scopeSpans\":[{\"scope\":{\"name\":\"orion\"},\"spans\":[{\"traceId\":\"4bf92f3577b34da6a03ce6712dec7473\",\"spanId\":\"00f067aa0ba902b7\",\"name\":\"test\",\"startTimeUnixNano\":\"0\",\"endTimeUnixNano\":\"1000000\",\"attributes\":[{\"key\":\"duration_ms\",\"value\":{\"intValue\":\"1\"}}],\"traceState\":\"vendor=v\",\"status\":{\"code\":0}},{\"traceId\":\"4bf92f3577b34da6a03ce6712dec7473\",\"spanId\":\"00f067aa0ba902b7\",\"name\":\"test\",\"startTimeUnixNano\":\"0\",\"endTimeUnixNano\":\"2000000\",\"attributes\":[{\"key\":\"duration_ms\",\"value\":{\"intValue\":\"2\"}}],\"traceState\":\"vendor=v\",\"status\":{\"code\":2}}]}]}]}"
        );
        let empty = TraceState::parse("").expect("empty tracestate");
        assert!(
            !render_batch(&[span(200, 1)], Some(&empty)).contains("traceState"),
            "empty tracestate is omitted"
        );
    }

    #[test]
    fn exporter_emits_once_per_batch_and_skips_empty() {
        let emissions = Arc::new(PortableAtomicU64::new(0));
        let exporter =
            OtlpJsonSpanExporter::new(Arc::new(CountingSink { emissions: Arc::clone(&emissions) }));
        assert_eq!(exporter.export(&[], None).expect("empty accepted"), ExportOutcome::Accepted);
        assert_eq!(emissions.load(), 0, "empty batch emits nothing");
        assert_eq!(
            exporter.export(&[span(200, 1), span(200, 2)], None).expect("batch accepted"),
            ExportOutcome::Accepted
        );
        assert_eq!(emissions.load(), 1, "one document per batch");
    }

    #[test]
    fn escape_neutralizes_json_breakers() {
        let mut out = alloc::string::String::new();
        super::push_escaped(&mut out, "a\"b\\c\nd\u{1}e");
        assert_eq!(out, "a\\\"b\\\\c\\nd\\u0001e");
    }

    #[test]
    fn renders_name_instants_parent_and_attributes() {
        use super::FinishedSpanAttributeValue;
        let linked = span(201, 3)
            .with_parent_span_id([0x00, 0xf0, 0x67, 0xaa, 0x0b, 0xa9, 0x02, 0xb7])
            .with_attribute("http.method", FinishedSpanAttributeValue::Text("POST"))
            .with_attribute("http.status_code", FinishedSpanAttributeValue::Integer(201))
            .with_attribute("hostile", FinishedSpanAttributeValue::Text("a\"b"));
        let rendered = render_batch(&[linked], None);
        assert!(rendered.contains("\"name\":\"test\""), "name rendered: {rendered}");
        assert!(rendered.contains("\"startTimeUnixNano\":\"0\""), "start rendered: {rendered}");
        assert!(rendered.contains("\"endTimeUnixNano\":\"3000000\""), "end rendered: {rendered}");
        assert!(
            rendered.contains("\"parentSpanId\":\"00f067aa0ba902b7\""),
            "parent rendered: {rendered}"
        );
        assert!(
            rendered.contains("\"key\":\"http.method\",\"value\":{\"stringValue\":\"POST\"}"),
            "text attribute rendered: {rendered}"
        );
        assert!(
            rendered.contains("\"key\":\"http.status_code\",\"value\":{\"intValue\":\"201\"}"),
            "integer attribute rendered: {rendered}"
        );
        assert!(rendered.contains("a\\\"b"), "attribute text escaped: {rendered}");
        assert!(!rendered.contains("\"code\":2"), "201 stays unset: {rendered}");
    }

    #[test]
    fn export_never_errors() {
        let exporter =
            OtlpJsonSpanExporter::new(Arc::new(CountingSink { emissions: Arc::new(PortableAtomicU64::new(0)) }));
        let result: Result<ExportOutcome, DomainError> = exporter.export(&[span(200, 0)], None);
        assert_eq!(result.expect("export ok"), ExportOutcome::Accepted);
    }
}
