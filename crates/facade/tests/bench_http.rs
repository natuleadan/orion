//! HTTP pipeline A/B micro-benchmark (evidence harness, not a gate).
//!
//! Run explicitly: `cargo xtask bench-http` (or
//! `cargo test -p orion-facade --release --test bench_http -- --ignored --nocapture`).
//! Compares a direct invoker call (baseline) against the full
//! facade pipeline dispatch on the same echo handler and prints
//! `METRIC` lines. Numbers are machine-local evidence; nothing in
//! `cargo xtask validate` depends on them.

use std::collections::BTreeMap;
use std::time::Instant;

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, OperationCall,
    OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid,
};
use orion_facade::{Pipeline, PipelineRequest};

const ITERATIONS: u32 = 20_000;

#[derive(Debug)]
struct Echo;

impl OperationInvoker for Echo {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            Ok(OperationOutput { status: 200, payload: call.payload, metadata: BTreeMap::new() })
        })
    }
}

fn context() -> CallContext {
    CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([9; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    )
}

fn run<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(future)
}

#[test]
#[ignore = "benchmark harness: run via cargo xtask bench-http"]
fn http_pipeline_bench_ab() {
    run(async {
        let ctx = context();
        let echo = Echo;
        let call = OperationCall {
            operation: String::from("orders.list"),
            payload: b"bench".to_vec(),
            metadata: BTreeMap::new(),
        };
        let empty: BTreeMap<String, String> = BTreeMap::new();

        // Warmup both paths.
        for _ in 0..1_000 {
            echo.invoke(&ctx, call.clone()).await.expect("warmup direct");
        }
        let mut pipeline = Pipeline::new();
        for _ in 0..1_000 {
            pipeline
                .invoke(PipelineRequest::new(&ctx, &call, &echo, &empty, "GET", "/orders"))
                .await
                .expect("warmup pipeline");
        }

        let started = Instant::now();
        for _ in 0..ITERATIONS {
            let out = echo.invoke(&ctx, call.clone()).await.expect("direct");
            assert_eq!(out.status, 200);
        }
        let baseline = started.elapsed();

        let mut pipeline = Pipeline::new();
        let started = Instant::now();
        for _ in 0..ITERATIONS {
            let out = pipeline
                .invoke(PipelineRequest::new(&ctx, &call, &echo, &empty, "GET", "/orders"))
                .await
                .expect("pipeline");
            assert_eq!(out.status, 200);
        }
        let pipelined = started.elapsed();

        let per_sec = |elapsed: std::time::Duration| -> u64 {
            let nanos = elapsed.as_nanos();
            u128::from(ITERATIONS)
                .checked_mul(1_000_000_000)
                .and_then(|total| total.checked_div(nanos))
                .map_or(0, |ops| u64::try_from(ops).unwrap_or(u64::MAX))
        };
        let baseline_ops = per_sec(baseline);
        let pipeline_ops = per_sec(pipelined);
        let overhead_bps = baseline_ops
            .saturating_sub(pipeline_ops)
            .checked_mul(10_000)
            .and_then(|scaled| scaled.checked_div(baseline_ops))
            .unwrap_or(0);

        println!("METRIC baseline_ops_per_sec {baseline_ops}");
        println!("METRIC pipeline_ops_per_sec {pipeline_ops}");
        println!("METRIC pipeline_overhead_bps {overhead_bps}");
        println!(
            "METRIC iterations {ITERATIONS} baseline_ms {} pipeline_ms {}",
            baseline.as_millis(),
            pipelined.as_millis()
        );
        assert!(baseline_ops > 0 && pipeline_ops > 0, "measurement must be positive");
    });
}
