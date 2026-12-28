//! Automatic server spans opened at the dispatch edge.
//!
//! Capture runs only when the consumer configured a span exporter through
//! the builder; without one, dispatch pays nothing. The span name is the
//! matched route template from the mux metadata (or the method token), so
//! raw paths never enter span names or attributes.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use orion_contracts::SampleRate;
use orion_contracts::observe::{
    ExportOutcome, FinishedSpan, FinishedSpanAttributeValue, SPAN_CHANNEL_CAPACITY,
    SpanBatchChannel, SpanExporter, TraceContext,
};

#[path = "server_span_export.rs"]
mod export_impl;

use crate::http_server::HttpRequest;
use orion_mux::http_util::fnv_digest;
use orion_mux::mux::ProtocolMux;

#[derive(Clone)]
enum SpanSink {
    Direct(Arc<dyn SpanExporter + Send + Sync>),
    Batched {
        exporter: Arc<dyn SpanExporter + Send + Sync>,
        channel: Arc<std::sync::Mutex<SpanBatchChannel>>,
    },
}

/// Configured span exporter shared across connections.
#[derive(Clone)]
pub struct SpanRuntime {
    sink: SpanSink,
    sample_rate: SampleRate,
    export_failures: Arc<std::sync::atomic::AtomicU64>,
}

impl fmt::Debug for SpanRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpanRuntime").finish_non_exhaustive()
    }
}

impl SpanRuntime {
    /// Wraps the consumer's span exporter at `sample_rate`.
    #[must_use]
    pub fn new(exporter: Arc<dyn SpanExporter + Send + Sync>, sample_rate: SampleRate) -> Self {
        Self {
            sink: SpanSink::Direct(exporter),
            sample_rate,
            export_failures: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }

    /// Wraps the consumer's span exporter behind the bounded batch channel.
    ///
    /// Spans buffer in process and flush when the channel fills or on
    /// flush; overflow is dropped and counted, never queued
    /// unboundedly behind a slow exporter.
    #[must_use]
    pub fn new_batched(exporter: Arc<dyn SpanExporter + Send + Sync>, sample_rate: SampleRate) -> Self {
        Self {
            sink: SpanSink::Batched {
                exporter,
                channel: Arc::new(std::sync::Mutex::new(SpanBatchChannel::new())),
            },
            sample_rate,
            export_failures: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }

    /// Wraps the consumer's span exporter sampling every span.
    ///
    /// # Panics
    ///
    /// Panics when the maximum sample rate is rejected, which cannot
    /// happen for the constant rate.
    #[must_use]
    pub fn all(exporter: Arc<dyn SpanExporter + Send + Sync>) -> Self {
        Self::new(exporter, SampleRate::new(SampleRate::MAX).expect("max sample rate is valid"))
    }

    fn record_export_failure(&self) {
        self.export_failures.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Offers one finished span to the exporter, buffering when batched.
    pub(crate) fn export_span(
        &self,
        span: FinishedSpan,
        state: Option<&orion_contracts::observe::TraceState<'_>>,
    ) {
        match &self.sink {
            SpanSink::Direct(exporter) => match exporter.export(&[span], state) {
                Ok(ExportOutcome::Accepted) => {}
                Ok(_) | Err(_) => self.record_export_failure(),
            },
            SpanSink::Batched { exporter, channel } => {
                let batch = match channel.lock() {
                    Ok(mut buffered) => {
                        let _ = buffered.try_push(span);
                        if buffered.len() >= SPAN_CHANNEL_CAPACITY {
                            let (spans, count) = buffered.take_batch();
                            Some((spans, count))
                        } else {
                            None
                        }
                    }
                    Err(_) => None,
                };
                if let Some((spans, count)) = batch {
                    self.export_outside_lock(exporter.as_ref(), channel, &spans[..count], state);
                }
            }
        }
    }

    /// Flushes buffered spans and shuts down the wrapped exporter (app shutdown).
    pub(crate) fn shutdown(&self) {
        self.flush();
        let exporter = match &self.sink {
            SpanSink::Direct(exporter) | SpanSink::Batched { exporter, .. } => exporter,
        };
        if exporter.shutdown().is_err() {
            self.record_export_failure();
        }
    }

    /// Flushes buffered spans and the wrapped exporter.
    pub(crate) fn flush(&self) {
        match &self.sink {
            SpanSink::Direct(exporter) => {
                if exporter.flush().is_err() {
                    self.record_export_failure();
                }
            }
            SpanSink::Batched { exporter, channel } => {
                let batch = match channel.lock() {
                    Ok(mut buffered) => {
                        if buffered.is_empty() {
                            None
                        } else {
                            let (spans, count) = buffered.take_batch();
                            Some((spans, count))
                        }
                    }
                    Err(_) => None,
                };
                if let Some((spans, count)) = batch {
                    self.export_outside_lock(exporter.as_ref(), channel, &spans[..count], None);
                }
                if exporter.flush().is_err() {
                    self.record_export_failure();
                }
            }
        }
    }

    /// Returns spans dropped by the bounded batch channel (0 when direct).
    #[must_use]
    pub fn dropped_spans(&self) -> u64 {
        match &self.sink {
            SpanSink::Direct(_) => 0,
            SpanSink::Batched { channel, .. } => channel.lock().map_or(0, |buffered| buffered.dropped()),
        }
    }

    /// Returns the cumulative count of span export, flush, or shutdown failures.
    #[must_use]
    pub fn export_failures(&self) -> u64 {
        self.export_failures.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Spawns a background task flushing buffered spans every `interval` until `cancel` fires.
    ///
    /// Performs one final flush when `cancel` is triggered before exiting.
    #[must_use]
    pub fn spawn_periodic_flush(
        &self,
        interval: std::time::Duration,
        cancel: orion_contracts::CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let runtime = self.clone();
        tokio::spawn(async move {
            let period = interval.max(std::time::Duration::from_millis(1));
            loop {
                tokio::select! {
                    () = cancel.wait() => {
                        runtime.flush();
                        break;
                    }
                    () = tokio::time::sleep(period) => {
                        runtime.flush();
                    }
                }
            }
        })
    }

    /// Returns whether `span` is sampled under the configured rate without sequential clustering.
    pub(crate) fn should_sample(&self, span: &FinishedSpan) -> bool {
        self.sample_rate.should_sample_mixed(u64::from_le_bytes(span.context.span_id))
    }
}

/// Opens a user span linked to `parent`, continuing its trace.
///
/// The consumer picks the seed, which must be unique per span within
/// the trace (for instance from a per-request counter or a unique
/// request id hash, never from the operation name alone); the span id
/// derives deterministically from it, so a repeated seed repeats the
/// span id and its sampling decision.
///
/// # Examples
///
/// ```
/// use orion_contracts::TraceContext;
/// use orion_server::user_span;
///
/// let parent = TraceContext { trace_id: [1; 16], span_id: [2; 8] };
/// let span = user_span(&parent, "handler.work", 0, 1_000_000, 200, 7);
/// assert_eq!(span.parent_span_id, Some([2; 8]));
/// assert_eq!(span.context.trace_id, [1; 16]);
/// ```
#[must_use]
pub fn user_span(
    parent: &TraceContext,
    name: &'static str,
    start_unix_nano: u64,
    end_unix_nano: u64,
    status: u16,
    seed: u64,
) -> FinishedSpan {
    FinishedSpan::child(parent, name, start_unix_nano, end_unix_nano, status, seed)
}

/// Exports one user span through `runtime` when sampling admits it.
///
/// Export failure is ignored, matching the server-span path: telemetry
/// never fails the operation it observes.
pub fn export_user_span(runtime: &SpanRuntime, span: FinishedSpan) {
    if runtime.should_sample(&span) {
        runtime.export_span(span, None);
    }
}

struct UserSpanGuard<'a> {
    runtime: &'a SpanRuntime,
    parent: &'a TraceContext,
    name: &'static str,
    seed: u64,
    start: u64,
    finished: bool,
}

impl<'a> UserSpanGuard<'a> {
    fn new(runtime: &'a SpanRuntime, parent: &'a TraceContext, name: &'static str, seed: u64) -> Self {
        Self {
            runtime,
            parent,
            name,
            seed,
            start: unix_nano_now(),
            finished: false,
        }
    }

    fn finish(mut self, status: u16) {
        self.finished = true;
        export_user_span(
            self.runtime,
            user_span(self.parent, self.name, self.start, unix_nano_now(), status, self.seed),
        );
    }
}

impl Drop for UserSpanGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            export_user_span(
                self.runtime,
                user_span(self.parent, self.name, self.start, unix_nano_now(), 500, self.seed),
            );
        }
    }
}

/// Runs `work`, exports its user span, and returns the work result.
///
/// The closure returns the terminal status alongside its value; the
/// span instants are measured around the call, so the consumer only
/// chooses the parent, name, and seed. If `work` unwinds on panic, the
/// RAII guard still exports the span with status `500`.
pub fn with_user_span<R>(
    runtime: &SpanRuntime,
    parent: &TraceContext,
    name: &'static str,
    seed: u64,
    work: impl FnOnce() -> (R, u16),
) -> R {
    let guard = UserSpanGuard::new(runtime, parent, name, seed);
    let (value, status) = work();
    guard.finish(status);
    value
}

/// Runs async `work`, exports its user span, and returns the result.
///
/// The async counterpart of [`with_user_span`] for handlers whose
/// work suspends: instants are measured around the awaited future, and
/// dropping or panicking before completion still exports status `500`.
pub async fn with_user_span_async<R>(
    runtime: &SpanRuntime,
    parent: &TraceContext,
    name: &'static str,
    seed: u64,
    work: impl std::future::Future<Output = (R, u16)>,
) -> R {
    let guard = UserSpanGuard::new(runtime, parent, name, seed);
    let (value, status) = work.await;
    guard.finish(status);
    value
}

/// Builds the validated ambient trace metadata for one inbound request.
pub(crate) fn ambient_trace_metadata(headers: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut metadata = BTreeMap::new();
    if let Some(traceparent) = headers.get("traceparent") && TraceContext::parse_traceparent(traceparent).is_some() {
        metadata.insert(String::from("traceparent"), traceparent.clone());
    }
    if let Some(tracestate) = headers.get("tracestate") && TraceContext::parse_tracestate(tracestate).is_some() {
        metadata.insert(String::from("tracestate"), tracestate.clone());
    }
    if let Some(baggage) = headers.get("baggage") && TraceContext::parse_baggage(baggage).is_some() {
        metadata.insert(String::from("baggage"), baggage.clone());
    }
    metadata
}

/// Fields captured before dispatch for one server span.
pub(crate) struct ServerSpanCapture {
    runtime: SpanRuntime,
    context: TraceContext,
    parent_span_id: Option<[u8; 8]>,
    sampled: bool,
    pub(crate) name: &'static str,
    pub(crate) route: Option<&'static str>,
    method: &'static str,
    pub(crate) trace_state: Option<String>,
    start_unix_nano: u64,
}

impl ServerSpanCapture {
    /// Captures the inbound context of `request` against the mux routes.
    pub(crate) fn capture(
        request: &HttpRequest,
        mux: &ProtocolMux,
        runtime: SpanRuntime,
    ) -> Self {
        let parent = request
            .headers
            .get("traceparent")
            .and_then(|header| TraceContext::parse_traceparent_flags(header));
        let route = route_template(mux, &request.method, &request.path);
        let method = static_method(&request.method);
        let derivation = next_derivation();
        let trace_id = parent.map_or_else(|| derived_trace_id(request, derivation), |(ctx, _)| ctx.trace_id);
        let span_id = derived_span_id(request, &trace_id, derivation);
        let sampled = parent.map_or_else(
            || runtime.sample_rate.should_sample_mixed(u64::from_le_bytes(span_id)),
            |(_, flags)| (flags & 0x01) != 0,
        );
        Self {
            runtime,
            context: TraceContext { trace_id, span_id },
            parent_span_id: parent.map(|(ctx, _)| ctx.span_id),
            sampled,
            name: route.unwrap_or(method),
            route,
            method,
            trace_state: request.headers.get("tracestate").cloned(),
            start_unix_nano: unix_nano_now(),
        }
    }

    /// Returns the trace context assigned to this captured span.
    pub(crate) fn context(&self) -> TraceContext {
        self.context
    }

    /// Returns whether this server span is marked sampled.
    #[cfg(test)]
    pub(crate) fn is_sampled(&self) -> bool {
        self.sampled
    }

    /// Formats the W3C `traceparent` reflecting this server span and sampling flag.
    #[cfg(test)]
    pub(crate) fn traceparent(&self) -> String {
        let flags = if self.sampled { "01" } else { "00" };
        format!(
            "00-{}-{}-{flags}",
            crate::access_log::hex_bytes(&self.context.trace_id),
            crate::access_log::hex_bytes(&self.context.span_id),
        )
    }

    /// Exports the finished span for terminal `status`; export failure is counted, never thrown.
    pub(crate) fn finish(&self, status: u16) {
        if !self.sampled {
            return;
        }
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
        self.runtime.export_span(span, state.as_ref());
    }
}

/// Returns the mux route template matching `(method, path)`, if any.
pub(crate) fn route_template(mux: &ProtocolMux, method: &str, path: &str) -> Option<&'static str> {
    mux.routes_metadata()
        .into_iter()
        .find(|(candidate, pattern)| *candidate == method && orion_mux::http_util::pattern_matches(pattern, path))
        .map(|(_, pattern)| pattern)
}

/// Maps a method token onto its static label, or the generic HTTP label.
pub(crate) fn static_method(method: &str) -> &'static str {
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

static DERIVATION_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn next_derivation() -> u64 {
    DERIVATION_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

fn derived_trace_id(request: &HttpRequest, derivation: u64) -> [u8; 16] {
    let first = fnv_digest(&request.method, &request.path, &derivation.to_le_bytes());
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

fn derived_span_id(request: &HttpRequest, trace_id: &[u8; 16], derivation: u64) -> [u8; 8] {
    let mut seed_material = [0_u8; 24];
    seed_material[..16].copy_from_slice(trace_id);
    seed_material[16..].copy_from_slice(&derivation.to_le_bytes());
    let digest = fnv_digest(&request.method, &request.path, &seed_material);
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

