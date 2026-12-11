//! Automatic server spans opened at the dispatch edge.
//!
//! Capture runs only when the consumer configured a span exporter through
//! the builder; without one, dispatch pays nothing. The span name is the
//! matched route template from the mux metadata (or the method token), so
//! raw paths never enter span names or attributes.

use std::fmt;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use orion_contracts::observe::{
    FinishedSpan, FinishedSpanAttributeValue, SpanExporter, TraceContext,
};

use crate::http_server::HttpRequest;
use crate::http_util::fnv_digest;
use crate::mux::ProtocolMux;

/// Configured span exporter shared across connections.
#[derive(Clone)]
pub(crate) struct SpanRuntime {
    exporter: Arc<dyn SpanExporter + Send + Sync>,
}

impl fmt::Debug for SpanRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpanRuntime").finish_non_exhaustive()
    }
}

impl SpanRuntime {
    /// Wraps the consumer's span exporter.
    pub(crate) fn new(exporter: Arc<dyn SpanExporter + Send + Sync>) -> Self {
        Self { exporter }
    }

    /// Returns a shared handle to the wrapped exporter.
    pub(crate) fn exporter(&self) -> Arc<dyn SpanExporter + Send + Sync> {
        Arc::clone(&self.exporter)
    }
}

/// Fields captured before dispatch for one server span.
pub(crate) struct ServerSpanCapture {
    exporter: Arc<dyn SpanExporter + Send + Sync>,
    context: TraceContext,
    parent_span_id: Option<[u8; 8]>,
    name: &'static str,
    route: Option<&'static str>,
    method: &'static str,
    trace_state: Option<String>,
    start_unix_nano: u64,
}

impl ServerSpanCapture {
    /// Captures the inbound context of `request` against the mux routes.
    pub(crate) fn capture(
        request: &HttpRequest,
        mux: &ProtocolMux,
        exporter: Arc<dyn SpanExporter + Send + Sync>,
    ) -> Self {
        let parent = request
            .headers
            .get("traceparent")
            .and_then(|header| TraceContext::parse_traceparent(header));
        let route = mux
            .routes_metadata()
            .into_iter()
            .find(|(method, pattern)| *method == request.method && pattern_matches(pattern, &request.path))
            .map(|(_, pattern)| pattern);
        let method = static_method(&request.method);
        let trace_id = parent.map_or_else(|| derived_trace_id(request), |ctx| ctx.trace_id);
        Self {
            exporter,
            context: TraceContext { trace_id, span_id: derived_span_id(request, &trace_id) },
            parent_span_id: parent.map(|ctx| ctx.span_id),
            name: route.unwrap_or(method),
            route,
            method,
            trace_state: request.headers.get("tracestate").cloned(),
            start_unix_nano: unix_nano_now(),
        }
    }

    /// Exports the finished span for terminal `status`; export failure is ignored.
    pub(crate) fn finish(&self, status: u16) {
        let mut span = FinishedSpan::new(
            self.context,
            self.name,
            self.start_unix_nano,
            unix_nano_now(),
            status,
        )
        .with_attribute("http.method", FinishedSpanAttributeValue::Text(self.method))
        .with_attribute(
            "http.status_code",
            FinishedSpanAttributeValue::Integer(i64::from(status)),
        );
        if let Some(parent) = self.parent_span_id {
            span = span.with_parent_span_id(parent);
        }
        if let Some(route) = self.route {
            span =
                span.with_attribute("http.route", FinishedSpanAttributeValue::Text(route));
        }
        let state = self.trace_state.as_deref().and_then(TraceContext::parse_tracestate);
        let _ = self.exporter.export(&[span], state.as_ref());
    }
}

/// Decides whether a concrete request path satisfies a mux template.
fn pattern_matches(pattern: &str, path: &str) -> bool {
    let bare = path.split_once('?').map_or(path, |(head, _)| head);
    if pattern == bare {
        return true;
    }
    let mut pattern_segments = pattern.split('/');
    let mut path_segments = bare.split('/');
    loop {
        match (pattern_segments.next(), path_segments.next()) {
            (None, None) => return true,
            (Some(segment), Some(value)) => {
                let placeholder = segment.len() >= 2
                    && segment.starts_with('{')
                    && segment.ends_with('}');
                if !placeholder && segment != value {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

/// Maps a method token onto its static label, or the generic HTTP label.
fn static_method(method: &str) -> &'static str {
    match method {
        "GET" => "GET",
        "POST" => "POST",
        "PUT" => "PUT",
        "PATCH" => "PATCH",
        "DELETE" => "DELETE",
        "HEAD" => "HEAD",
        "OPTIONS" => "OPTIONS",
        _ => "HTTP",
    }
}

fn derived_trace_id(request: &HttpRequest) -> [u8; 16] {
    let first = fnv_digest(&request.method, &request.path, &request.body);
    let request_id = request.headers.get("x-request-id").map_or("", String::as_str);
    let second = fnv_digest(&request.path, &request.method, request_id.as_bytes());
    let mut trace_id = [0_u8; 16];
    trace_id[..8].copy_from_slice(&first.to_le_bytes());
    trace_id[8..].copy_from_slice(&second.to_le_bytes());
    if trace_id == [0_u8; 16] {
        trace_id[0] = 1;
    }
    trace_id
}

fn derived_span_id(request: &HttpRequest, trace_id: &[u8; 16]) -> [u8; 8] {
    let digest = fnv_digest(&request.method, &request.path, trace_id);
    let mut span_id = digest.to_le_bytes();
    if span_id == [0_u8; 8] {
        span_id[0] = 1;
    }
    span_id
}

fn unix_nano_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use orion_contracts::{DomainError, ErrorKind};
    use orion_contracts::observe::{
        ExportOutcome, FinishedSpan, SpanExporter, TraceState,
    };

    use super::ServerSpanCapture;
    use crate::http_server::HttpRequest;
    use crate::mux::{HttpProtocolAdapter, MatchPriority, ProtocolMux};

    #[derive(Debug)]
    struct VecExporter {
        spans: Arc<Mutex<Vec<FinishedSpan>>>,
    }

    impl SpanExporter for VecExporter {
        fn export(
            &self,
            spans: &[FinishedSpan],
            _state: Option<&TraceState<'_>>,
        ) -> Result<ExportOutcome, DomainError> {
            let mut captured = self
                .spans
                .lock()
                .map_err(|_poisoned| DomainError::new(ErrorKind::Internal, "TEST_SINK_LOCK", "spans lock poisoned"))?;
            captured.extend(spans.iter().copied());
            Ok(ExportOutcome::Accepted)
        }
    }

    #[derive(Debug)]
    struct MetaHttp;

    impl HttpProtocolAdapter for MetaHttp {
        fn name(&self) -> &'static str {
            "meta"
        }
        fn matches_http(&self, _method: &str, _path: &str, _upgrade: Option<&str>) -> MatchPriority {
            MatchPriority::NoMatch
        }
        fn routes_metadata(&self) -> &'static [(&'static str, &'static str)] {
            &[("POST", "/orders/{id}"), ("GET", "/health")]
        }
    }

    fn request(method: &str, path: &str) -> HttpRequest {
        HttpRequest {
            method: String::from(method),
            path: String::from(path),
            headers: BTreeMap::from([(
                String::from("traceparent"),
                String::from("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
            )]),
            body: Vec::new(),
            is_http2: false,
        }
    }

    #[test]
    fn capture_links_parent_names_template_and_finish_exports() {
        let mut mux = ProtocolMux::new();
        mux.register_http(Box::new(MetaHttp));
        let exporter = VecExporter { spans: Arc::new(Mutex::new(Vec::new())) };
        let captured = Arc::clone(&exporter.spans);
        let capture = ServerSpanCapture::capture(
            &request("POST", "/orders/42"),
            &mux,
            Arc::new(exporter),
        );
        capture.finish(201);

        let spans = captured.lock().expect("spans lock");
        assert_eq!(spans.len(), 1, "exactly one span exported: {spans:?}");
        let span = &spans[0];
        assert_eq!(
            span.context.trace_id[0],
            0x4b,
            "trace id continues the inbound trace: {span:?}"
        );
        assert_eq!(
            span.parent_span_id,
            Some([0x00, 0xf0, 0x67, 0xaa, 0x0b, 0xa9, 0x02, 0xb7]),
            "parent is the inbound span id"
        );
        assert_ne!(span.context.span_id, [0_u8; 8], "a child span id was derived");
        assert_eq!(span.name, "/orders/{id}", "template name, never the raw path");
        assert_eq!(span.status, 201, "terminal status kept");
        assert!(span.end_unix_nano >= span.start_unix_nano, "instants ordered");
        let keys: Vec<&str> = span.attributes.iter().map(|attr| attr.key).collect();
        assert_eq!(
            keys,
            vec!["http.method", "http.status_code", "http.route", ""],
            "closed attributes in order: {keys:?}"
        );
        assert!(
            capture
                .trace_state
                .is_none(),
            "absent tracestate stays absent"
        );
    }

    #[test]
    fn unmatched_route_falls_back_to_the_method_label() {
        let mux = ProtocolMux::new();
        let exporter = VecExporter { spans: Arc::new(Mutex::new(Vec::new())) };
        let capture = ServerSpanCapture::capture(
            &request("DELETE", "/elsewhere"),
            &mux,
            Arc::new(exporter),
        );
        assert_eq!(capture.name, "DELETE", "method token is the fallback name");
        assert_eq!(capture.route, None, "no route attribute without a template");
    }
}
