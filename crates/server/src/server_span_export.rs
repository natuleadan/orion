//! Lock-free batch export helper for `SpanRuntime`.

use orion_contracts::observe::{ExportOutcome, FinishedSpan, SpanBatchChannel, SpanExporter, TraceState};

use super::SpanRuntime;

impl SpanRuntime {
    pub(super) fn export_outside_lock(
        &self,
        exporter: &dyn SpanExporter,
        channel: &std::sync::Mutex<SpanBatchChannel>,
        spans: &[FinishedSpan],
        state: Option<&TraceState<'_>>,
    ) {
        match exporter.export(spans, state) {
            Ok(ExportOutcome::Accepted) => {}
            Ok(ExportOutcome::Retryable) => {
                if let Ok(mut buffered) = channel.lock() {
                    buffered.restore_batch(spans);
                }
            }
            _ => {
                if let Ok(mut buffered) = channel.lock() {
                    buffered.account_dropped(spans.len());
                }
                self.record_export_failure();
            }
        }
    }
}
