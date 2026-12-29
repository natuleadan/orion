//! Cardinality-safe observability helpers closing residual gaps.
//!
//! Sharded RED counters, unmatched-route accounting, deterministic sampling,
//! trace context parsing, and a cooperative single-handler guard.

use crate::context::PortableAtomicU64;
use crate::error::DomainError;
use crate::metrics::{RedSnapshot, StatusClass, StatusClassSnapshot};

#[path = "observe_buckets.rs"]
mod buckets;
#[path = "observe_channel.rs"]
mod channel;
#[path = "observe_sampler.rs"]
mod sampler;
#[path = "observe_span.rs"]
mod span;
#[cfg(all(feature = "alloc", feature = "otel"))]
#[path = "observe_span_rich.rs"]
mod span_rich;
#[cfg(all(feature = "alloc", feature = "otel"))]
#[path = "observe_otlp.rs"]
mod otlp;
#[cfg(all(feature = "alloc", feature = "otel"))]
#[path = "observe_otlp_logs.rs"]
mod otlp_logs;
#[cfg(all(feature = "alloc", feature = "otel"))]
pub use otlp::OtlpJsonSpanExporter;
#[cfg(all(feature = "alloc", feature = "otel"))]
pub use otlp_logs::{OtlpLogRecord, OtlpSeverity, render_otlp_logs_json};
#[cfg(all(feature = "alloc", feature = "otel"))]
pub use span_rich::{
    RichSpanAttrValue, RichSpanAttribute, RichSpanLimits, RichSpanRecord, SpanEvent, SpanLink,
    truncate_utf8_floor,
};
#[path = "observe_text.rs"]
mod text;

pub use buckets::{DurationBuckets, MAX_DURATION_BUCKETS};
pub use channel::{
    FlushOutcome, PushOutcome, SPAN_CHANNEL_CAPACITY, SPAN_CHANNEL_DROPPED_TOTAL,
    SPAN_EXPORT_FAILURES_TOTAL, SpanBatchChannel,
};
pub use sampler::{
    LeafSampler, ParentContext, ParentOrigin, ParentSampled, RATIO_SCALE_56, RatioRule,
    SamplingDecision, TraceSampler,
};
pub use span::{
    FINISHED_SPAN_MAX_ATTRIBUTES, FinishedSpan, FinishedSpanAttribute, FinishedSpanAttributeValue,
    SpanKind,
};
use text::{mix_u64, parse_traceparent_parts};

/// Number of RED shards bounding contention on hot paths.
pub const RED_SHARDS: usize = 8;

/// Sharded rate, error, and duration counters.
#[derive(Debug)]
pub struct ShardedRedMetrics {
    s0: crate::metrics::RedMetrics,
    s1: crate::metrics::RedMetrics,
    s2: crate::metrics::RedMetrics,
    s3: crate::metrics::RedMetrics,
    s4: crate::metrics::RedMetrics,
    s5: crate::metrics::RedMetrics,
    s6: crate::metrics::RedMetrics,
    s7: crate::metrics::RedMetrics,
    buckets: buckets::DurationBuckets,
    classes: crate::metrics::StatusClassCounts,
}

impl ShardedRedMetrics {
    /// Creates a fresh sharded counter set.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            s0: crate::metrics::RedMetrics::new(),
            s1: crate::metrics::RedMetrics::new(),
            s2: crate::metrics::RedMetrics::new(),
            s3: crate::metrics::RedMetrics::new(),
            s4: crate::metrics::RedMetrics::new(),
            s5: crate::metrics::RedMetrics::new(),
            s6: crate::metrics::RedMetrics::new(),
            s7: crate::metrics::RedMetrics::new(),
            buckets: buckets::DurationBuckets::unbounded(),
            classes: crate::metrics::StatusClassCounts::new(),
        }
    }

    /// Records one observation on `shard` and returns its status class.
    pub fn record_on(&self, shard: usize, status: u16, duration_ms: u64) -> StatusClass {
        let class = match shard % RED_SHARDS {
            0 => self.s0.record(status, duration_ms),
            1 => self.s1.record(status, duration_ms),
            2 => self.s2.record(status, duration_ms),
            3 => self.s3.record(status, duration_ms),
            4 => self.s4.record(status, duration_ms),
            5 => self.s5.record(status, duration_ms),
            6 => self.s6.record(status, duration_ms),
            _ => self.s7.record(status, duration_ms),
        };
        self.classes.record(class)
    }

    /// Returns the duration buckets validated at construction.
    #[must_use]
    pub const fn buckets(&self) -> &buckets::DurationBuckets {
        &self.buckets
    }

    /// Returns the bounded `2xx`/`4xx`/`5xx` class counters.
    #[must_use]
    pub fn class_snapshot(&self) -> StatusClassSnapshot {
        self.classes.snapshot()
    }

    /// Returns the summed snapshot across all shards.
    #[must_use]
    pub fn snapshot_total(&self) -> RedSnapshot {
        let mut requests = 0_u64;
        let mut errors = 0_u64;
        let mut duration_ms = 0_u64;
        for snap in [
            self.s0.snapshot(),
            self.s1.snapshot(),
            self.s2.snapshot(),
            self.s3.snapshot(),
            self.s4.snapshot(),
            self.s5.snapshot(),
            self.s6.snapshot(),
            self.s7.snapshot(),
        ] {
            requests = requests.saturating_add(snap.requests);
            errors = errors.saturating_add(snap.errors);
            duration_ms = duration_ms.saturating_add(snap.duration_ms);
        }
        RedSnapshot {
            requests,
            errors,
            duration_ms,
        }
    }
}

impl Default for ShardedRedMetrics {
    fn default() -> Self {
        Self::new()
    }
}

/// Stable metric name for requests matching no route.
pub const UNMATCHED_TOTAL: &str = "orion_unmatched_total";

/// Monotonic counter of requests matching no route.
#[derive(Debug)]
pub struct UnmatchedCounter {
    total: PortableAtomicU64,
}

impl UnmatchedCounter {
    /// Creates a fresh counter.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            total: PortableAtomicU64::new(0),
        }
    }

    /// Records one unmatched request and returns the new total.
    pub fn record(&self) -> u64 {
        self.total.fetch_add(1).saturating_add(1)
    }

    /// Returns the current total without mutating it.
    pub fn snapshot(&self) -> u64 {
        self.total.load()
    }
}

impl Default for UnmatchedCounter {
    fn default() -> Self {
        Self::new()
    }
}

static UNMATCHED: UnmatchedCounter = UnmatchedCounter::new();

/// Records one unmatched (404 without a route template) request.
pub fn record_unmatched() -> u64 {
    UNMATCHED.record()
}

/// Returns the process-wide unmatched total.
#[must_use]
pub fn unmatched_total() -> u64 {
    UNMATCHED.snapshot()
}

/// Deterministic sampling rate in parts per million.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SampleRate {
    parts_per_million: u32,
}

impl SampleRate {
    /// Maximum parts per million (samples everything).
    pub const MAX: u32 = 1_000_000;

    /// Creates a sampling rate, rejecting values above one million.
    #[must_use]
    pub const fn new(parts_per_million: u32) -> Option<Self> {
        if parts_per_million > Self::MAX {
            return None;
        }
        Some(Self { parts_per_million })
    }

    /// Returns the configured parts per million.
    #[must_use]
    pub const fn parts_per_million(self) -> u32 {
        self.parts_per_million
    }

    /// Returns whether `id` is sampled under this rate.
    #[must_use]
    pub fn should_sample(self, id: u64) -> bool {
        (id % u64::from(Self::MAX)) < u64::from(self.parts_per_million)
    }

    /// Returns whether `id` is sampled after bit-mixing to avoid sequential clustering.
    #[must_use]
    pub fn should_sample_mixed(self, id: u64) -> bool {
        (mix_u64(id) % u64::from(Self::MAX)) < u64::from(self.parts_per_million)
    }
}

/// Distributed trace context carried across service boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TraceContext {
    /// Sixteen-byte trace identifier.
    pub trace_id: [u8; 16],
    /// Eight-byte span identifier.
    pub span_id: [u8; 8],
}

impl TraceContext {
    /// Parses a `traceparent` header (`version-trace-span-flags`).
    #[must_use]
    pub fn parse_traceparent(header: &str) -> Option<Self> {
        Self::parse_traceparent_flags(header).map(|(context, _)| context)
    }

    /// Parses a `traceparent` header and returns both context and flags byte.
    #[must_use]
    pub fn parse_traceparent_flags(header: &str) -> Option<(Self, u8)> {
        let (trace_id, span_id, flags) = parse_traceparent_parts(header)?;
        Some((Self { trace_id, span_id }, flags))
    }

    /// Returns whether `header` is a valid `traceparent` with the sampled bit set.
    #[must_use]
    pub fn is_sampled_traceparent(header: &str) -> Option<bool> {
        Self::parse_traceparent_flags(header).map(|(_, flags)| (flags & 0x01) != 0)
    }

    /// Parses a W3C `tracestate` header carried alongside `traceparent`.
    #[must_use]
    pub fn parse_tracestate(header: &str) -> Option<TraceState<'_>> {
        TraceState::parse(header)
    }

    /// Parses a W3C `baggage` header carried alongside `traceparent`.
    #[must_use]
    pub fn parse_baggage(header: &str) -> Option<Baggage<'_>> {
        Baggage::parse(header)
    }
}

#[path = "observe_header.rs"]
mod header_impl;

pub use header_impl::{
    BAGGAGE_MAX_ENTRIES, BAGGAGE_MAX_KEY_LEN, BAGGAGE_MAX_LEN, BAGGAGE_MAX_VALUE_LEN, Baggage,
    TRACESTATE_MAX_ENTRIES, TRACESTATE_MAX_LEN, TRACESTATE_MAX_VALUE_LEN, TraceState,
};

/// Outcome reported by a [`SpanExporter`] after a batch is offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ExportOutcome {
    /// Every span in the batch was accepted.
    Accepted,
    /// The sink is busy; the caller may retry the batch.
    Retryable,
    /// The sink rejected the batch permanently.
    Rejected,
}

/// Dependency-free, object-safe sink for finished spans.
///
/// Implementations own their transport; the core never links an external trace SDK.
pub trait SpanExporter {
    /// Offers a batch of finished spans to the sink.
    ///
    /// # Errors
    ///
    /// Returns a [`DomainError`] when the sink cannot be reached at all.
    fn export(
        &self,
        spans: &[FinishedSpan],
        state: Option<&TraceState<'_>>,
    ) -> Result<ExportOutcome, DomainError>;

    /// Flushes spans buffered by the sink.
    ///
    /// # Errors
    ///
    /// Returns a [`DomainError`] when buffered spans cannot be flushed.
    fn flush(&self) -> Result<(), DomainError> {
        Ok(())
    }

    /// Releases sink resources; no further exports are expected.
    ///
    /// # Errors
    ///
    /// Returns a [`DomainError`] when shutdown cannot complete.
    fn shutdown(&self) -> Result<(), DomainError> {
        Ok(())
    }
}

const _: Option<&dyn SpanExporter> = None;

/// Cooperative guard ensuring a single handler owns a resource.
#[derive(Debug)]
pub struct SingleHandleGuard {
    held: PortableAtomicU64,
}

impl SingleHandleGuard {
    /// Creates a free guard.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            held: PortableAtomicU64::new(0),
        }
    }

    /// Acquires the guard, returning `false` when already held.
    pub fn try_acquire(&self) -> bool {
        self.held.compare_exchange(0, 1)
    }

    /// Releases the guard.
    pub fn is_held(&self) -> bool {
        self.held.load() != 0
    }

    /// Releases the guard.
    pub fn release(&self) {
        self.held.store(0);
    }
}

impl Default for SingleHandleGuard {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorKind;

    #[test]
    fn tracestate_round_trips_and_rejects_malformed() {
        let raw = "congo=t61rcWkgMzE,rojo=00f067aa0ba902b7";
        let state = TraceState::parse(raw).expect("valid tracestate");
        assert_eq!(state.len(), 2, "member count");
        assert_eq!(state.get("congo"), Some("t61rcWkgMzE"), "first value");
        assert_eq!(state.get("rojo"), Some("00f067aa0ba902b7"), "second value");
        assert_eq!(state.as_str(), raw, "raw text preserved");
        assert!(TraceState::parse("").expect("empty state").is_empty(), "empty is valid");
        assert!(TraceState::parse("congo=a,congo=b").is_none(), "duplicate key");
        assert!(TraceState::parse("congo=bad,value").is_none(), "missing equals");
        assert!(TraceState::parse("congo=a=b").is_none(), "extra equals");
        assert!(TraceState::parse("Congo=a").is_none(), "uppercase key");
        let value = core::str::from_utf8(&[b'a'; 258]).expect("ascii value");
        let mut oversized = [0_u8; 264];
        oversized[..6].copy_from_slice(b"congo=");
        oversized[6..].copy_from_slice(value.as_bytes());
        let oversized = core::str::from_utf8(&oversized).expect("ascii header");
        assert!(TraceState::parse(oversized).is_none(), "value too long");
        let long = core::str::from_utf8(&[b'x'; TRACESTATE_MAX_LEN + 1]).expect("ascii header");
        assert!(TraceState::parse(long).is_none(), "header too long");
    }

    #[test]
    fn baggage_round_trips_values_properties_and_rejects_malformed() {
        let raw = "sessionId=abc123;Secure, userId=42, theme=dark%20mode";
        let baggage = Baggage::parse(raw).expect("valid baggage");
        assert_eq!(baggage.len(), 3, "member count");
        assert_eq!(baggage.get("sessionId"), Some("abc123"), "value drops properties");
        assert_eq!(baggage.get("theme"), Some("dark%20mode"), "percent-encoding kept");
        assert_eq!(baggage.get("absent"), None, "absent key");
        let mut entries = baggage.entries();
        assert_eq!(entries.next(), Some(("sessionId", "abc123")), "first entry");
        assert_eq!(entries.next(), Some(("userId", "42")), "second entry");
        assert_eq!(entries.next(), Some(("theme", "dark%20mode")), "third entry");
        assert_eq!(entries.next(), None, "entries exhausted");
        assert!(Baggage::parse("").expect("empty baggage").is_empty(), "empty is valid");
        assert!(TraceContext::parse_baggage("k=v").is_some(), "via trace context");
        assert!(Baggage::parse("k=a,k=b").is_none(), "duplicate key");
        assert!(Baggage::parse("k").is_none(), "missing equals");
        assert!(Baggage::parse("k=").is_none(), "empty value");
        assert!(Baggage::parse("=v").is_none(), "empty key");
        assert!(Baggage::parse("bad key=v").is_none(), "space in key");
        assert!(Baggage::parse("k=a;b").is_some(), "bare property allowed");
        assert!(Baggage::parse("k=a;").is_none(), "empty property");
        assert!(Baggage::parse("k=a b").is_none(), "space in value");
        assert!(Baggage::parse(&"x".repeat(BAGGAGE_MAX_LEN + 1)).is_none(), "header too long");
    }

    #[test]
    fn tracestate_is_available_next_to_traceparent() {
        let parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        assert!(TraceContext::parse_traceparent(parent).is_some(), "parent valid");
        assert!(TraceContext::parse_tracestate("vendor=value").is_some(), "state valid");
    }

    #[test]
    fn span_exporter_stays_object_safe_and_reports_failure() {
        struct Sink;
        impl SpanExporter for Sink {
            fn export(
                &self,
                spans: &[FinishedSpan],
                _state: Option<&TraceState<'_>>,
            ) -> Result<ExportOutcome, DomainError> {
                if spans.is_empty() {
                    return Err(DomainError::new(
                        ErrorKind::InvalidInput,
                        "empty_batch",
                        "no spans",
                    ));
                }
                Ok(ExportOutcome::Accepted)
            }
        }

        let exporter: &dyn SpanExporter = &Sink;
        let context = TraceContext::parse_traceparent(
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        )
        .expect("valid parent");
        let spans = [FinishedSpan::new(context, "test", 0, 3_000_000, 200)];
        let state = TraceState::parse("vendor=value");
        assert_eq!(
            exporter.export(&spans, state.as_ref()).expect("export"),
            ExportOutcome::Accepted,
            "batch accepted"
        );
        assert!(exporter.export(&[], None).is_err(), "empty batch rejected");
        assert!(exporter.flush().is_ok(), "default flush");
        assert!(exporter.shutdown().is_ok(), "default shutdown");
    }
}
