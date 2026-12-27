//! Async job entry contract: 202 submit, polling, delete, SSE events.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use orion_contracts::{
    CallContext, CancellationToken, CorrelationId, OperationCall, OperationInvoker,
    ProjectionRole, ReadConsistency, TenantScope, Uuid,
};
use orion_server::JobRoutes;
use orion_runtime::{InMemoryJobStore, JobQueue, JobStorePort, SharedJobQueue};

fn context() -> CallContext {
    CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([3; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    )
}

fn run<F>(future: F) -> F::Output
where
    F: std::future::Future,
{
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(future)
}

fn call(operation: &str, payload: &str, metadata: BTreeMap<String, String>) -> OperationCall {
    OperationCall {
        operation: operation.to_string(),
        payload: payload.as_bytes().to_vec(),
        metadata,
    }
}

fn ids() -> BTreeMap<String, String> {
    BTreeMap::new()
}

#[test]
fn submit_poll_delete_and_events_share_one_truth() {
    let store: Arc<dyn JobStorePort> = Arc::new(InMemoryJobStore::new());
    let shared = SharedJobQueue(Arc::new(Mutex::new(
        JobQueue::default().with_store(Arc::clone(&store)),
    )));
    let routes = JobRoutes::new(shared.clone());
    let ctx = context();

    // Submit -> 202 pending, mirrored in the store.
    let submitted = run(routes.invoke(
        &ctx,
        call(
            "jobs.submit",
            "job-1",
            BTreeMap::from([(String::from("now_ms"), String::from("100"))]),
        ),
    ))
    .expect("submit");
    assert_eq!(submitted.status, 202);
    let body = String::from_utf8(submitted.payload).expect("utf8");
    assert!(body.contains("\"id\":\"job-1\""), "submit echoes id: {body}");
    assert!(body.contains("\"status\":\"pending\""), "submit echoes pending: {body}");
    assert_eq!(store.get("job-1").expect("readable").expect("mirrored").status, orion_runtime::JobStatus::Pending);

    // Worker leases and completes through the same queue.
    {
        let mut guard = shared.0.lock().expect("lock");
        let leased = guard.pop_next(150).expect("lease");
        assert_eq!(leased.id, "job-1");
        guard.complete("job-1", 200);
    }

    // Polling observes the completion; the store agrees.
    let polled = run(routes.invoke(&ctx, call("jobs.get", "job-1", ids()))).expect("poll");
    assert_eq!(polled.status, 200);
    let body = String::from_utf8(polled.payload).expect("utf8");
    assert!(body.contains("\"status\":\"completed\""), "poll sees completion: {body}");
    assert_eq!(
        store.get("job-1").expect("readable").expect("mirrored").status,
        orion_runtime::JobStatus::Completed
    );

    // SSE drains the same transitions for this subscriber.
    let events = run(routes.invoke(&ctx, call("jobs.events", "", ids()))).expect("events");
    assert_eq!(events.status, 200);
    let text = String::from_utf8(events.payload).expect("utf8");
    assert!(text.contains("id: job-1\nevent: pending"), "sse pending frame: {text}");
    assert!(text.contains("id: job-1\nevent: completed"), "sse completed frame: {text}");
    let drained_again = run(routes.invoke(&ctx, call("jobs.events", "", ids()))).expect("events");
    assert_eq!(drained_again.payload.len(), 0, "subscriber drains exactly once");

    // Delete -> 204, then polling and the store agree it is gone.
    let deleted = run(routes.invoke(&ctx, call("jobs.delete", "job-1", ids()))).expect("delete");
    assert_eq!(deleted.status, 204);
    assert_eq!(deleted.payload.len(), 0);
    assert!(store.get("job-1").expect("readable").is_none(), "store removal mirrors delete");
    let missing = run(routes.invoke(&ctx, call("jobs.get", "job-1", ids())))
        .expect_err("poll after delete");
    assert_eq!(missing.code(), "JOB_NOT_FOUND");
}

#[test]
fn delete_processing_conflicts_and_unknowns_are_typed() {
    let shared = SharedJobQueue::default();
    let routes = JobRoutes::new(shared.clone());
    let ctx = context();

    routes.submit("busy", orion_runtime::JobLane::Standard, None, 0).expect("submit");
    {
        let mut guard = shared.0.lock().expect("lock");
        guard.pop_next(10).expect("lease");
    }
    let conflict = routes.delete_job("busy").expect_err("delete while leased");
    assert_eq!(conflict.code(), "JOB_ALREADY_PROCESSING");

    let missing = routes.delete_job("ghost").expect_err("delete unknown");
    assert_eq!(missing.code(), "JOB_NOT_FOUND");
    assert_eq!(missing.kind(), orion_contracts::ErrorKind::NotFound);

    let rerun = routes.submit("busy", orion_runtime::JobLane::Standard, None, 20);
    assert_eq!(
        rerun.expect_err("submit while processing").code(),
        "JOB_ALREADY_PROCESSING",
        "duplicate submit of a leased job conflicts"
    );

    let unknown = run(routes.invoke(&ctx, call("jobs.nope", "busy", ids())))
        .expect_err("unknown operation");
    assert_eq!(unknown.code(), "JOB_ROUTE_UNKNOWN");
}

#[test]
fn invalid_ids_and_callback_injection_reject() {
    let routes = JobRoutes::new(SharedJobQueue::default());

    for bad in ["", "has space", "slash/id", "quote\"id", "semi;colon"] {
        let err = routes
            .submit(bad, orion_runtime::JobLane::Standard, None, 0)
            .expect_err("invalid id rejects");
        assert_eq!(err.code(), "JOB_ID_INVALID", "id {bad:?}");
    }
    let long = "x".repeat(129);
    assert_eq!(
        routes
            .submit(&long, orion_runtime::JobLane::Standard, None, 0)
            .expect_err("oversized id")
            .code(),
        "JOB_ID_INVALID"
    );

    // Callback URLs pass through SSRF validation on enqueue.
    let blocked = routes.submit(
        "cb",
        orion_runtime::JobLane::Standard,
        Some(String::from("http://127.0.0.1/hook")),
        0,
    );
    assert!(blocked.is_err(), "loopback callback rejected: {blocked:?}");
    assert!(routes.poll("cb").is_err(), "rejected submit leaves no job");
}

#[test]
fn direct_methods_match_invoker_contract() {
    let routes = JobRoutes::new(SharedJobQueue::default());
    let submitted = routes
        .submit("direct-1", orion_runtime::JobLane::Vip, None, 7)
        .expect("submit");
    assert_eq!(submitted.status, 202);
    let body = String::from_utf8(submitted.payload).expect("utf8");
    assert!(body.contains("\"lane\":\"vip\""), "lane rendered: {body}");
    assert!(body.contains("\"callback_url\":null"), "null callback rendered: {body}");

    let polled = routes.poll("direct-1").expect("poll");
    assert_eq!(polled.status, 200);
    let deleted = routes.delete_job("direct-1").expect("delete pending");
    assert_eq!(deleted.status, 204);
}

#[test]
fn sse_id_line_cannot_forge_frames_from_direct_runtime_ids() {
    let shared = SharedJobQueue::default();
    let routes = JobRoutes::new(shared.clone());

    // Bypass the helper boundary: enqueue directly with a hostile id.
    {
        let mut guard = shared.0.lock().expect("lock");
        guard
            .enqueue("bad\nid: forged", orion_runtime::JobLane::Standard, None, 0)
            .expect("direct enqueue");
    }
    let events = routes.events_text().expect("events");
    let text = String::from_utf8(events.payload).expect("utf8");
    assert!(
        !text.lines().any(|line| line == "id: forged"),
        "no forged frame line: {text:?}"
    );
    assert!(text.contains("id: bad_id__forged"), "sanitized id line: {text}");
    assert!(text.contains("bad\\nid: forged"), "data stays JSON-escaped verbatim: {text}");
}

#[test]
fn lane_and_now_metadata_parse_strictly() {
    let routes = JobRoutes::new(SharedJobQueue::default());
    let ctx = context();

    let bad_lane = run(routes.invoke(
        &ctx,
        call(
            "jobs.submit",
            "strict-1",
            BTreeMap::from([(String::from("lane"), String::from("VIP"))]),
        ),
    ))
    .expect_err("uppercase lane is not silently downgraded");
    assert_eq!(bad_lane.code(), "JOB_LANE_INVALID");
    assert!(routes.poll("strict-1").is_err(), "rejected submit left no job");

    let bad_now = run(routes.invoke(
        &ctx,
        call(
            "jobs.submit",
            "strict-2",
            BTreeMap::from([(String::from("now_ms"), String::from("abc"))]),
        ),
    ))
    .expect_err("non-numeric now_ms rejects instead of mixing clocks");
    assert_eq!(bad_now.code(), "JOB_NOW_INVALID");
}

#[test]
fn events_filter_keeps_only_the_named_job() {
    let routes = JobRoutes::new(SharedJobQueue::default());
    routes.submit("alpha", orion_runtime::JobLane::Standard, None, 0).expect("submit a");
    routes.submit("beta", orion_runtime::JobLane::Standard, None, 1).expect("submit b");

    let filtered = routes.events_text_for("alpha").expect("filtered events");
    let text = String::from_utf8(filtered.payload).expect("utf8");
    assert!(text.contains("id: alpha"), "alpha frame present: {text}");
    assert!(!text.contains("beta"), "beta frames filtered out: {text}");

    let invalid = routes.events_text_for("bad id").expect_err("invalid filter id");
    assert_eq!(invalid.code(), "JOB_ID_INVALID");
}
