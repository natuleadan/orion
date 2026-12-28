//! Bounded, caller-pumped span batch channel with drop accounting.
//!
//! The channel never spawns a thread or task: the owner calls [`flush_to`]
//! to hand a batch to a [`SpanExporter`]. Spans that cannot fit, or that a
//! failing sink cannot accept, are discarded and counted on a stable metric.

use crate::context::PortableAtomicU64;
use crate::error::DomainError;

use super::{ExportOutcome, FinishedSpan, SpanExporter, TraceContext, TraceState};

/// Stable metric name for spans dropped by the bounded channel.
pub const SPAN_CHANNEL_DROPPED_TOTAL: &str = "orion_span_channel_dropped_total";

/// Stable metric name for span export or shutdown failures reported by sinks.
pub const SPAN_EXPORT_FAILURES_TOTAL: &str = "orion_span_export_failures_total";

/// Default bounded capacity of a [`SpanBatchChannel`].
pub const SPAN_CHANNEL_CAPACITY: usize = 32;

const PLACEHOLDER: FinishedSpan = FinishedSpan::new(
    TraceContext { trace_id: [0_u8; 16], span_id: [0_u8; 8] },
    "",
    0,
    0,
    0,
);

/// Outcome of offering one span to a [`SpanBatchChannel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PushOutcome {
    /// The span entered the bounded buffer.
    Accepted,
    /// The buffer was full; the span was dropped and counted.
    Dropped,
}

/// Outcome of pumping one batch into a [`SpanExporter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FlushOutcome {
    /// No spans were buffered, so the sink was not called.
    Empty,
    /// The sink accepted the whole batch.
    Exported {
        /// Number of spans handed over.
        count: usize,
    },
    /// The sink asked for a retry; the batch remains buffered.
    Retained {
        /// Number of spans retained.
        count: usize,
    },
    /// The sink rejected the batch; it was dropped and counted.
    Dropped {
        /// Number of spans discarded.
        count: usize,
    },
}

/// Fixed-capacity FIFO of finished spans with a cumulative drop counter.
#[derive(Debug)]
pub struct SpanBatchChannel {
    spans: [FinishedSpan; SPAN_CHANNEL_CAPACITY],
    len: usize,
    dropped: PortableAtomicU64,
}

impl SpanBatchChannel {
    /// Creates an empty channel with [`SPAN_CHANNEL_CAPACITY`] slots.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            spans: [PLACEHOLDER; SPAN_CHANNEL_CAPACITY],
            len: 0,
            dropped: PortableAtomicU64::new(0),
        }
    }

    /// Offers one span, dropping and counting it when the channel is full.
    pub fn try_push(&mut self, span: FinishedSpan) -> PushOutcome {
        if self.len == SPAN_CHANNEL_CAPACITY {
            self.dropped.fetch_add(1);
            return PushOutcome::Dropped;
        }
        self.spans[self.len] = span;
        self.len += 1;
        PushOutcome::Accepted
    }

    /// Pumps the buffered batch into `exporter`, accounting for sink failures.
    ///
    /// # Errors
    ///
    /// Propagates the [`DomainError`] from [`SpanExporter::export`] after the
    /// whole undelivered batch has been dropped and counted.
    pub fn flush_to(
        &mut self,
        exporter: &dyn SpanExporter,
        state: Option<&TraceState<'_>>,
    ) -> Result<FlushOutcome, DomainError> {
        if self.len == 0 {
            return Ok(FlushOutcome::Empty);
        }
        let count = self.len;
        let outcome = match exporter.export(&self.spans[..count], state) {
            Ok(outcome) => outcome,
            Err(err) => {
                self.drop_buffered(count);
                return Err(err);
            }
        };
        match outcome {
            ExportOutcome::Accepted => {
                self.clear_buffered(count);
                Ok(FlushOutcome::Exported { count })
            }
            ExportOutcome::Retryable => Ok(FlushOutcome::Retained { count }),
            ExportOutcome::Rejected => {
                self.drop_buffered(count);
                Ok(FlushOutcome::Dropped { count })
            }
        }
    }

    /// Takes the buffered spans out of the channel under the caller's lock.
    ///
    /// Returns the fixed backing array and the number of valid entries so an
    /// exporter can run outside the lock; callers either restore the batch on
    /// retry or call [`Self::account_dropped`] when it is rejected.
    #[must_use]
    pub fn take_batch(&mut self) -> ([FinishedSpan; SPAN_CHANNEL_CAPACITY], usize) {
        let count = self.len;
        let spans = core::mem::replace(&mut self.spans, [PLACEHOLDER; SPAN_CHANNEL_CAPACITY]);
        self.len = 0;
        (spans, count)
    }

    /// Restores spans taken via [`Self::take_batch`] after a retryable export.
    pub fn restore_batch(&mut self, spans: &[FinishedSpan]) {
        for span in spans {
            let _ = self.try_push(*span);
        }
    }

    /// Accounts `count` spans taken via [`Self::take_batch`] as dropped.
    pub fn account_dropped(&mut self, count: usize) {
        self.dropped
            .fetch_add(u64::try_from(count).unwrap_or(u64::MAX));
    }

    /// Returns the cumulative count of discarded spans.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped.load()
    }

    /// Returns the number of buffered spans.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns whether no spans are buffered.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the fixed capacity of the channel.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        SPAN_CHANNEL_CAPACITY
    }

    fn drop_buffered(&mut self, count: usize) {
        self.dropped
            .fetch_add(u64::try_from(count).unwrap_or(u64::MAX));
        self.clear_buffered(count);
    }

    fn clear_buffered(&mut self, count: usize) {
        self.spans[..count].fill(PLACEHOLDER);
        self.len = 0;
    }
}

impl Default for SpanBatchChannel {
    fn default() -> Self {
        Self::new()
    }
}

const _: () = {
    const fn assert_send<T: Send>() {}
    assert_send::<SpanBatchChannel>();
};

#[cfg(test)]
mod tests {
    use crate::error::ErrorKind;

    use super::*;

    fn sample_span(seed: u8) -> FinishedSpan {
        let mut trace_id = [0_u8; 16];
        trace_id[0] = seed;
        FinishedSpan::new(
            TraceContext { trace_id, span_id: [seed; 8] },
            "sample",
            0,
            u64::from(seed) * 1_000_000,
            200,
        )
    }

    struct FixedSink(ExportOutcome);

    impl SpanExporter for FixedSink {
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
            Ok(self.0)
        }
    }

    struct FailSink;

    impl SpanExporter for FailSink {
        fn export(
            &self,
            _spans: &[FinishedSpan],
            _state: Option<&TraceState<'_>>,
        ) -> Result<ExportOutcome, DomainError> {
            Err(DomainError::new(
                ErrorKind::Unavailable,
                "sink_down",
                "unreachable",
            ))
        }
    }

    #[test]
    fn channel_drops_excess_and_counts_it() {
        let mut channel = SpanBatchChannel::new();
        assert_eq!(channel.len(), 0, "starts empty");
        assert_eq!(channel.capacity(), SPAN_CHANNEL_CAPACITY, "fixed capacity");
        for seed in 0..SPAN_CHANNEL_CAPACITY {
            let span = sample_span(u8::try_from(seed).expect("fits in u8"));
            assert_eq!(channel.try_push(span), PushOutcome::Accepted, "within capacity");
        }
        for _ in 0..2 {
            assert_eq!(channel.try_push(sample_span(99)), PushOutcome::Dropped, "over capacity");
        }
        assert_eq!(channel.len(), SPAN_CHANNEL_CAPACITY, "capacity not exceeded");
        assert_eq!(channel.dropped(), 2, "two excess spans counted");
        assert_eq!(SPAN_CHANNEL_DROPPED_TOTAL, "orion_span_channel_dropped_total");
        let sink = FixedSink(ExportOutcome::Accepted);
        assert_eq!(
            channel.flush_to(&sink, None),
            Ok(FlushOutcome::Exported {
                count: SPAN_CHANNEL_CAPACITY,
            }),
            "accepted batch"
        );
        assert_eq!(channel.dropped(), 2, "accepted batch drops nothing");
        assert!(channel.is_empty(), "buffer cleared");
    }

    #[test]
    fn sink_failure_drops_batch_and_counts_it() {
        let mut channel = SpanBatchChannel::new();
        assert_eq!(channel.flush_to(&FixedSink(ExportOutcome::Accepted), None), Ok(FlushOutcome::Empty), "empty flush");
        for _ in 0..3 {
            let _ = channel.try_push(sample_span(7));
        }
        let rejecting = FixedSink(ExportOutcome::Rejected);
        assert_eq!(channel.flush_to(&rejecting, None), Ok(FlushOutcome::Dropped { count: 3 }), "rejection drops");
        assert_eq!(channel.dropped(), 3, "rejection counted");
        assert!(channel.is_empty(), "rejected batch cleared");

        for _ in 0..2 {
            let _ = channel.try_push(sample_span(8));
        }
        let retrying = FixedSink(ExportOutcome::Retryable);
        assert_eq!(channel.flush_to(&retrying, None), Ok(FlushOutcome::Retained { count: 2 }), "retry retains");
        assert_eq!(channel.dropped(), 3, "retry counts nothing");
        assert_eq!(channel.len(), 2, "retry keeps buffer");

        assert!(channel.flush_to(&FailSink, None).is_err(), "sink error propagated");
        assert_eq!(channel.dropped(), 5, "sink error counted");
        assert!(channel.is_empty(), "failed batch cleared");
    }
}
