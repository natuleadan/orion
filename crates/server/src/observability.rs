//! Grouped observability wiring for composition roots.
//!
//! Primitives stay in `contracts`, redaction stays in `security`, and this
//! module groups the facade-level opt-ins a consumer switches on when
//! composing an application: a custom metrics registry rendered on the
//! admin surface and per-template route status counters.

use std::sync::{Arc, Mutex};

use orion_contracts::{AccessLogMode, BoxFuture, DomainError, EmailMessage, EmailPort, ErrorKind, LogSink};

pub use orion_contracts::{BoundedSummary, SUMMARY_BUCKET_BOUNDS_MS};
pub use orion_contracts::metrics_registry::{
    MetricCounter, MetricGauge, MetricHistogram, InstrumentCatalog,
};

pub use orion_contracts::ResponseTimeHeaderMode;

/// Reference in-memory email sink recording every sent message.
///
/// Development and test wiring only: messages stay in process memory
/// in send order and are never delivered anywhere.
pub struct InMemoryEmailSink {
    sent: Arc<Mutex<Vec<EmailMessage>>>,
}

impl InMemoryEmailSink {
    /// Creates an empty sink.
    #[must_use]
    pub fn new() -> Self {
        Self { sent: Arc::new(Mutex::new(Vec::new())) }
    }

    /// Returns a snapshot of every message sent so far, in send order.
    #[must_use]
    pub fn messages(&self) -> Vec<EmailMessage> {
        self.sent.lock().map_or_else(|_| Vec::new(), |sent| sent.clone())
    }
}

impl Default for InMemoryEmailSink {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for InMemoryEmailSink {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let count = self.sent.lock().map_or(0, |sent| sent.len());
        f.debug_struct("InMemoryEmailSink").field("count", &count).finish_non_exhaustive()
    }
}

impl EmailPort for InMemoryEmailSink {
    fn send(&self, message: EmailMessage) -> BoxFuture<'_, Result<(), DomainError>> {
        Box::pin(async move {
            let mut sent = self.sent.lock().map_err(|_poisoned| {
                DomainError::new(ErrorKind::Internal, "EMAIL_SINK_LOCK", "email sink lock poisoned")
            })?;
            sent.push(message);
            Ok(())
        })
    }
}

pub use crate::access_log::{AccessLogSubjectMode, RedirectLogLevel};
pub use crate::app_logger::AppLogger;
pub use crate::file_log_sink::FileLogSink;
#[cfg(feature = "outbound-http")]
#[path = "otlp_http_config.rs"]
mod otlp_http_config;
#[cfg(feature = "outbound-http")]
#[path = "otlp_http_sink.rs"]
mod otlp_http_sink;
#[cfg(feature = "outbound-http")]
pub use otlp_http_config::{OtlpHttpConfig, OtlpSignal};
#[cfg(feature = "outbound-http")]
pub use otlp_http_sink::{OtlpHttpSink, TelemetryExportScope};
pub use crate::health_probes::{
    CgroupMemoryIndicator, PoolHealthProbe, ProcessLivenessIndicator,
};
pub use crate::server_span::{
    SpanRuntime, SystemTraceEntropy, TRACE_FLAG_RANDOM, TRACE_FLAG_SAMPLED, TraceIdEntropy,
    export_user_span, user_span, with_user_span, with_user_span_async,
};
pub use crate::trace_scope::{
    current_ambient_request_id, current_ambient_trace, with_ambient_trace,
};

impl crate::builder::AppBuilder {
    /// Appends the consumer's custom metric families to the admin
    /// Prometheus exposition served on the admin listener.
    #[must_use]
    pub fn with_metrics_registry(mut self, registry: Arc<InstrumentCatalog>) -> Self {
        self.metrics_registry = Some(registry);
        self
    }

    /// Wires bearer JWT authentication around `issuer` in one call.
    #[cfg(feature = "auth")]
    #[must_use]
    pub fn with_jwt_auth(self, issuer: orion_auth::TokenIssuer) -> Self {
        let router = orion_auth::AuthRouter::new(vec![orion_auth::CredentialSource::Bearer])
            .with_issuer(issuer);
        self.with_auth_router(Arc::new(router))
    }

    /// Composes the SLO section in the admin exposition (opt-in).
    ///
    /// The first scrape after startup fixes the baseline; once the
    /// window observes `window_requests` requests, the budget gauges
    /// render and the baseline rotates. A zero window or a target at
    /// or above 1000 permille disables the section.
    #[must_use]
    pub fn with_slo(mut self, window_requests: u64, target_permille: u32) -> Self {
        self.slo_window = if window_requests == 0 || target_permille >= 1_000 {
            None
        } else {
            Some((window_requests, target_permille))
        };
        self
    }

    /// Exports server spans through the bounded batch channel (opt-in).
    ///
    /// Spans buffer in process, flush when the channel fills or at
    /// application shutdown, and overflow drops are counted instead of
    /// queueing unboundedly behind a slow exporter.
    #[must_use]
    pub fn with_span_exporter_batched(
        mut self,
        exporter: Arc<dyn orion_contracts::observe::SpanExporter + Send + Sync>,
        rate: orion_contracts::SampleRate,
    ) -> Self {
        self.span_exporter = Some(crate::server_span::SpanRuntime::new_batched(exporter, rate));
        self
    }

    /// Records status counters per route template (opt-in).
    ///
    /// Templates come from mux route metadata, so cardinality stays
    /// bounded by the declared routes; raw paths are never recorded.
    #[must_use]
    pub fn with_route_status_metrics(mut self) -> Self {
        self.metrics_opt_ins.status = true;
        self
    }

    /// Records duration histograms per route template (opt-in).
    ///
    /// Uses bounded millisecond buckets over mux route templates so
    /// cardinality stays bounded by declared routes.
    #[must_use]
    pub fn with_route_duration_metrics(mut self) -> Self {
        self.metrics_opt_ins.duration = true;
        self
    }

    /// Records RED outcome counters for dispatched requests (opt-in).
    ///
    /// Builder-built apps do not record RED outcomes for dispatched
    /// requests unless a metrics consumer is configured
    /// (`with_red_metrics`, `with_route_status_metrics`,
    /// `with_route_duration_metrics` or `with_metrics_registry`); the
    /// pipeline instances built for this app then record outcomes at
    /// their exit.
    #[must_use]
    pub fn with_red_metrics(mut self) -> Self {
        self.metrics_opt_ins.red = true;
        self
    }

    /// Attaches a structured application logger flushed and closed on shutdown.
    #[must_use]
    pub fn with_app_logger(mut self, logger: AppLogger) -> Self {
        self.logger = Some(logger);
        self
    }

    /// Registers a named health indicator served on `/_live`, `/_ready`, and `/_health`.
    #[must_use]
    pub fn with_health_probe(
        mut self,
        name: impl Into<String>,
        indicator: Arc<dyn orion_contracts::HealthProbe + Send + Sync>,
    ) -> Self {
        self.health_probes.push((name.into(), indicator));
        self
    }

    /// Selects the response-time header emitted at finish sites (default
    /// `Off`). Values are whole-request totals computed before the head is
    /// written; a handler-set header of the same name wins.
    #[must_use]
    pub fn with_response_time_header(mut self, mode: ResponseTimeHeaderMode) -> Self {
        self.response_time_header_mode = mode;
        self
    }

    /// Selects the access-log line format (default key=value; JSON is an
    /// opt-in preset with identical fields and redaction).
    #[cfg(feature = "resilience")]
    #[must_use]
    pub fn with_access_log_format(mut self, format: crate::access_log::AccessLogFormat) -> Self {
        self.access_log_format = format.clone();
        if let Some(rt) = self.access_log.take() {
            self.access_log = Some(rt.with_format(format));
        }
        self
    }

    /// Selects a template access-log format with `${field}` placeholders.
    #[cfg(feature = "resilience")]
    #[must_use]
    pub fn with_access_log_template(self, pattern: impl Into<String>) -> Self {
        self.with_access_log_format(crate::access_log::AccessLogFormat::Template(pattern.into()))
    }

    /// Adds one custom access-log tag provider evaluated over captured fields.
    #[cfg(feature = "resilience")]
    #[must_use]
    pub fn with_access_log_extra_field(
        mut self,
        name: impl Into<String>,
        provider: crate::access_log::AccessLogExtraFieldProvider,
    ) -> Self {
        let name = name.into();
        self.access_log_extra_fields.push((name.clone(), std::sync::Arc::clone(&provider)));
        if let Some(rt) = self.access_log.take() {
            self.access_log = Some(rt.with_custom_tag(name, provider));
        }
        self
    }

    /// Installs an access-log skip predicate over captured fields.
    #[cfg(feature = "resilience")]
    #[must_use]
    pub fn with_access_log_excluder(mut self, excluder: crate::access_log::AccessLogExcluder) -> Self {
        self.access_log_excluder = Some(std::sync::Arc::clone(&excluder));
        if let Some(rt) = self.access_log.take() {
            self.access_log = Some(rt.with_excluder(excluder));
        }
        self
    }

    /// Installs an access-log completion callback invoked after emitted lines.
    #[cfg(feature = "resilience")]
    #[must_use]
    pub fn with_access_log_completion_hook(mut self, completion_hook: crate::access_log::AccessLogCompletionHook) -> Self {
        self.access_log_completion_hook = Some(std::sync::Arc::clone(&completion_hook));
        if let Some(rt) = self.access_log.take() {
            self.access_log = Some(rt.with_completion_hook(completion_hook));
        }
        self
    }

    /// Configures whether authenticated subjects are included in access-log lines.
    #[must_use]
    pub fn with_access_log_subject_mode(mut self, mode: AccessLogSubjectMode) -> Self {
        self.access_log_subject_mode = mode;
        if let Some(rt) = self.access_log.take() {
            self.access_log = Some(rt.with_subject_mode(mode));
        }
        self
    }

    /// Configures the access-log severity emitted for `3xx` redirect responses.
    #[must_use]
    pub fn with_access_log_redirect_level(mut self, level: RedirectLogLevel) -> Self {
        self.access_log_redirect_level = level;
        if let Some(rt) = self.access_log.take() {
            self.access_log = Some(rt.with_redirect_level(level));
        }
        self
    }

    /// Configures the slow-call threshold (milliseconds) for access-log lines.
    #[must_use]
    pub fn with_access_log_slow_threshold_ms(mut self, threshold_ms: u64) -> Self {
        self.access_log_slow_threshold_ms = Some(threshold_ms);
        if let Some(rt) = self.access_log.take() {
            self.access_log = Some(
                rt.with_slow_thresholds(self.access_log_slow_threshold_ms, self.access_log_sse_slow_threshold_ms),
            );
        }
        self
    }

    /// Configures the slow-call threshold (milliseconds) for SSE access-log lines.
    ///
    /// Falls back to the normal threshold when unset; mode and
    /// sampling still apply before any slow marking.
    #[must_use]
    pub fn with_access_log_sse_slow_threshold_ms(mut self, threshold_ms: u64) -> Self {
        self.access_log_sse_slow_threshold_ms = Some(threshold_ms);
        if let Some(rt) = self.access_log.take() {
            self.access_log = Some(
                rt.with_slow_thresholds(self.access_log_slow_threshold_ms, self.access_log_sse_slow_threshold_ms),
            );
        }
        self
    }

    /// Emits an access-log line for every dispatched response.
    #[cfg(feature = "resilience")]
    #[must_use]
    pub fn with_access_log(mut self, sink: Arc<dyn LogSink>, mode: AccessLogMode) -> Self {
        self.access_log = Some(
            crate::access_log::AccessLogRuntime::new(sink, mode, 1_000)
                .with_format(self.access_log_format.clone())
                .with_subject_mode(self.access_log_subject_mode)
                .with_redirect_level(self.access_log_redirect_level)
                .with_slow_thresholds(self.access_log_slow_threshold_ms, self.access_log_sse_slow_threshold_ms)
                .with_extra_fields(self.access_log_extra_fields.clone())
                .with_excluder_opt(self.access_log_excluder.clone())
                .with_completion_hook_opt(self.access_log_completion_hook.clone()),
        );
        self
    }

    /// Emits access-log lines for a deterministic `sample_permille`
    /// share of eligible responses (values above 1000 behave as 1000).
    #[cfg(feature = "resilience")]
    #[must_use]
    pub fn with_access_log_sampled(
        mut self,
        sink: Arc<dyn LogSink>,
        mode: AccessLogMode,
        sample_permille: u32,
    ) -> Self {
        self.access_log = Some(
            crate::access_log::AccessLogRuntime::new(sink, mode, sample_permille)
                .with_format(self.access_log_format.clone())
                .with_subject_mode(self.access_log_subject_mode)
                .with_redirect_level(self.access_log_redirect_level)
                .with_slow_thresholds(self.access_log_slow_threshold_ms, self.access_log_sse_slow_threshold_ms)
                .with_extra_fields(self.access_log_extra_fields.clone())
                .with_excluder_opt(self.access_log_excluder.clone())
                .with_completion_hook_opt(self.access_log_completion_hook.clone()),
        );
        self
    }

    /// Enables a periodic background flush of batched spans every `interval_ms`
    /// milliseconds; `0` disables it (default). Requires a configured span exporter.
    #[must_use]
    pub const fn with_span_flush_interval_ms(mut self, interval_ms: u64) -> Self {
        self.span_flush_interval_ms = interval_ms;
        self
    }

    /// Installs an explicit access guard for the admin listener and permits
    /// non-loopback admin binds. Requests are authorized before any admin route.
    #[must_use]
    pub fn with_admin_authorizer(mut self, authorizer: Arc<dyn crate::admin_auth::AdminAuthorizer>) -> Self {
        self.admin_authorizer = Some(authorizer);
        self
    }

}
