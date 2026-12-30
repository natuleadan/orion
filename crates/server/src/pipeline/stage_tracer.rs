//! Opt-in per-stage timing tracer for pipeline execution.

use orion_contracts::CallContext;

/// Timing and error-code record emitted for one pipeline stage or child step.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StageTraceEvent {
    /// Pipeline stage identifier (e.g. `"ingress"`, `"auth"`, `"handler"`, `"egress"`).
    pub stage: &'static str,
    /// Optional child step label (e.g. guard or interceptor name).
    pub child: Option<String>,
    /// Elapsed wall-clock time in nanoseconds.
    pub elapsed_ns: u64,
    /// Error code if this stage produced a fault, or `None` on success.
    pub error_code: Option<&'static str>,
}

/// Opt-in observer notified as each pipeline stage completes.
pub trait StageTracer: Send + Sync {
    /// Records one completed stage trace event.
    fn on_stage(&self, ctx: &CallContext, event: &StageTraceEvent);
}

#[cfg(test)]
mod tests {
    use super::{StageTraceEvent, StageTracer};
    use crate::pipeline::{Pipeline, PipelineRequest};
    use orion_contracts::{
        BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, OperationCall,
        OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid,
    };
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    struct RecordingTracer(Mutex<Vec<&'static str>>);
    impl StageTracer for RecordingTracer {
        fn on_stage(&self, _ctx: &CallContext, event: &StageTraceEvent) {
            if let Ok(mut guard) = self.0.lock() {
                guard.push(event.stage);
            }
        }
    }

    struct OkInvoker;
    impl OperationInvoker for OkInvoker {
        fn invoke<'a>(
            &'a self,
            _ctx: &'a CallContext,
            _call: OperationCall,
        ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            Box::pin(async {
                Ok(OperationOutput {
                    status: 200,
                    payload: b"ok".to_vec(),
                    metadata: BTreeMap::new(),
                })
            })
        }
    }

    #[test]
    fn pipeline_emits_stage_trace_events_when_tracer_installed() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
        rt.block_on(async {
            let tracer = Arc::new(RecordingTracer(Mutex::new(Vec::new())));
            let cloned = Arc::clone(&tracer);
            let mut pipeline = Pipeline::new().with_stage_tracer(cloned);
            let ctx = CallContext::new(
                TenantScope::Global,
                CorrelationId::new(Uuid::from_bytes([3; 16])),
                CancellationToken::new(),
                ReadConsistency::Primary,
                ProjectionRole::Public,
            );
            let call = OperationCall {
                operation: String::from("GET /ping"),
                payload: Vec::new(),
                metadata: BTreeMap::new(),
            };
            let hdrs = BTreeMap::new();
            let invoker = OkInvoker;
            let req = PipelineRequest::new(&ctx, &call, &invoker, &hdrs, "GET", "/ping");
            let out = pipeline.invoke(req).await.expect("ok");
            assert_eq!(out.status, 200);
            let stages = tracer.0.lock().expect("lock").clone();
            assert_eq!(stages, vec!["ingress", "pre_handler", "handler", "egress"]);
        });
    }
}
