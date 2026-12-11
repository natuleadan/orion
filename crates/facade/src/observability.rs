//! Grouped observability wiring for composition roots.
//!
//! Primitives stay in `contracts`, redaction stays in `security`, and this
//! module groups the facade-level opt-ins a consumer switches on when
//! composing an application: a custom metrics registry rendered on the
//! admin surface and per-template route status counters.

use std::sync::Arc;

pub use orion_contracts::metrics_registry::{
    MetricCounter, MetricGauge, MetricHistogram, InstrumentCatalog,
};

pub use crate::file_log_sink::FileLogSink;
pub use crate::health_probes::{
    CgroupMemoryIndicator, PoolHealthProbe, ProcessLivenessIndicator,
};
pub use crate::server_span::{
    SpanRuntime, export_user_span, user_span, with_user_span, with_user_span_async,
};

impl crate::builder::AppBuilder {
    /// Appends the consumer's custom metric families to the admin
    /// Prometheus exposition served on the admin listener.
    #[must_use]
    pub fn with_metrics_registry(mut self, registry: Arc<InstrumentCatalog>) -> Self {
        self.metrics_registry = Some(registry);
        self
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
        self.route_status_metrics = true;
        self
    }
}
