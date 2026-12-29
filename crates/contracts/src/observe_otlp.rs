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
    ExportOutcome, FinishedSpan, FinishedSpanAttributeValue, SpanExporter, SpanKind, TraceState,
};

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Exports finished-span batches as OTLP/JSON documents to a log sink.
#[derive(Clone)]
pub struct OtlpJsonSpanExporter {
    sink: Arc<dyn LogSink>,
    service_name: Option<String>,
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
        Self { sink, service_name: None }
    }

    /// Attaches a `service.name` resource attribute to exported batches.
    #[must_use]
    pub fn with_service_name(mut self, service_name: impl Into<String>) -> Self {
        self.service_name = Some(service_name.into());
        self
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
        self.sink.emit(&render_batch_with_service(
            spans,
            state,
            self.service_name.as_deref(),
        ));
        Ok(ExportOutcome::Accepted)
    }
}

#[cfg(test)]
fn render_batch(spans: &[FinishedSpan], state: Option<&TraceState<'_>>) -> String {
    render_batch_with_service(spans, state, None)
}

/// Renders one batch as a compact OTLP/JSON `resourceSpans` document.
fn render_batch_with_service(
    spans: &[FinishedSpan],
    state: Option<&TraceState<'_>>,
    service_name: Option<&str>,
) -> String {
    let mut out = String::from("{\"resourceSpans\":[{\"resource\":{\"attributes\":[");
    if let Some(name) = service_name.filter(|s| !s.is_empty()) {
        out.push_str("{\"key\":\"service.name\",\"value\":{\"stringValue\":\"");
        push_escaped(&mut out, name);
        out.push_str("\"}}");
    }
    out.push_str("]},\"scopeSpans\":[{\"scope\":{\"name\":\"orion\"},\"spans\":[");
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
        if span.kind == SpanKind::Unspecified {
            out.push_str("\",\"startTimeUnixNano\":\"");
        } else {
            out.push_str("\",\"kind\":");
            out.push(char::from(HEX[usize::from(span.kind.code())]));
            out.push_str(",\"startTimeUnixNano\":\"");
        }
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
                    push_escaped_redacted(&mut out, attribute.key, text);
                    out.push('"');
                }
                FinishedSpanAttributeValue::Integer(value) => {
                    out.push_str("\"intValue\":\"");
                    out.push_str(&value.to_string());
                    out.push('"');
                }
                FinishedSpanAttributeValue::Bool(flag) => {
                    out.push_str("\"boolValue\":");
                    out.push_str(if flag { "true" } else { "false" });
                }
                FinishedSpanAttributeValue::FloatBits(bits) => {
                    let val = f64::from_bits(bits);
                    if val.is_finite() {
                        out.push_str("\"doubleValue\":");
                        out.push_str(&val.to_string());
                    } else {
                        out.push_str("\"stringValue\":\"non-finite\"");
                    }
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

pub(super) fn push_hex_lower(out: &mut String, bytes: &[u8]) {
    push_hex(out, bytes);
}

pub(super) fn push_escaped_json(out: &mut String, value: &str) {
    push_escaped(out, value);
}

pub(super) fn push_escaped_redacted(out: &mut String, key: &str, value: &str) {
    let lower_key = key.to_ascii_lowercase();
    if lower_key.contains("password")
        || lower_key.contains("passwd")
        || lower_key.contains("secret")
        || lower_key.contains("token")
        || lower_key.contains("authorization")
        || lower_key.contains("api_key")
        || lower_key.contains("api-key")
        || lower_key.contains("apikey")
        || lower_key.contains("cookie")
        || lower_key.contains("credential")
    {
        out.push_str("[REDACTED]");
        return;
    }
    let trimmed_lower = value.trim_start().to_ascii_lowercase();
    if trimmed_lower.starts_with("bearer ")
        || trimmed_lower.starts_with("basic ")
        || trimmed_lower.contains(" bearer ")
        || trimmed_lower.contains(" basic ")
    {
        out.push_str("[REDACTED]");
        return;
    }
    push_escaped(out, value);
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

    #[test]
    fn exporter_renders_service_name_resource_attribute() {
        struct CaptureSink(Arc<std::sync::Mutex<alloc::vec::Vec<alloc::string::String>>>);
        impl crate::LogSink for CaptureSink {
            fn emit(&self, line: &str) {
                self.0.lock().expect("lock").push(alloc::string::String::from(line));
            }
        }
        let rendered = super::render_batch_with_service(&[span(200, 1)], None, Some("orders\"svc"));
        assert!(
            rendered.contains("\"resource\":{\"attributes\":[{\"key\":\"service.name\",\"value\":{\"stringValue\":\"orders\\\"svc\"}}]}"),
            "service.name attribute rendered and escaped: {rendered}"
        );
        let empty_name = super::render_batch_with_service(&[span(200, 1)], None, Some(""));
        assert!(
            empty_name.contains("\"resource\":{\"attributes\":[]}"),
            "empty service_name keeps empty resource attributes: {empty_name}"
        );
        let default_rendered = render_batch(&[span(200, 1)], None);
        assert!(
            default_rendered.contains("\"resource\":{\"attributes\":[]}"),
            "unset service_name keeps empty resource attributes: {default_rendered}"
        );
        let captured = Arc::new(std::sync::Mutex::new(alloc::vec::Vec::new()));
        let exporter = OtlpJsonSpanExporter::new(Arc::new(CaptureSink(Arc::clone(&captured))))
            .with_service_name("billing");
        assert_eq!(exporter.export(&[span(200, 1)], None).expect("export"), ExportOutcome::Accepted);
        let lines = captured.lock().expect("lock");
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("\"service.name\",\"value\":{\"stringValue\":\"billing\"}"));
    }

    #[test]
    fn redacts_sensitive_span_attributes_and_renders_kind_bool_and_float() {
        use super::{FinishedSpanAttributeValue, SpanKind};
        let s = span(200, 2)
            .with_kind(SpanKind::Server)
            .with_attribute("authorization", FinishedSpanAttributeValue::Text("Bearer sk_live_canary_9876543210"))
            .with_attribute("note", FinishedSpanAttributeValue::Text("Basic dXNlcjpwYXNz"))
            .with_attribute("ok", FinishedSpanAttributeValue::Bool(true))
            .with_attribute("ratio", FinishedSpanAttributeValue::FloatBits(1.5_f64.to_bits()));
        let rendered = render_batch(&[s], None);
        assert!(rendered.contains("\"kind\":2"), "server kind rendered: {rendered}");
        assert!(rendered.contains("\"boolValue\":true"), "bool rendered: {rendered}");
        assert!(rendered.contains("\"doubleValue\":1.5"), "double rendered: {rendered}");
        assert!(!rendered.contains("sk_live_canary_9876543210"), "secret redacted: {rendered}");
        assert!(!rendered.contains("dXNlcjpwYXNz"), "basic redacted: {rendered}");
    }
}
