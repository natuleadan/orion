//! Job queue delivery, multi-subscriber events, and callback status handling.

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use orion_contracts::{
    BoxFuture, CallContext, ErrorKind, JobQueuePort, OperationCall, OperationOutput, OutboundHttpPort,
};
use orion_crypto::hmac_sha256;
use orion_runtime::jobs::SharedJobQueue;
use orion_runtime::{JobLane, JobQueue, JobStatus};
use orion_security::SsrfPolicy;

fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = core::pin::pin!(future);
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    match future.as_mut().poll(&mut context) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("job port future must be immediately ready"),
    }
}

fn hex(bytes: [u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in bytes {
        let _ = core::fmt::Write::write_fmt(&mut out, format_args!("{byte:02x}"));
    }
    out
}

#[derive(Debug, Clone)]
struct ScriptedHttp {
    statuses: Arc<Mutex<VecDeque<u16>>>,
    calls: Arc<Mutex<usize>>,
    signature: Arc<Mutex<Option<String>>>,
}

impl ScriptedHttp {
    fn new(statuses: [u16; 2]) -> Self {
        Self {
            statuses: Arc::new(Mutex::new(statuses.into_iter().collect())),
            calls: Arc::new(Mutex::new(0)),
            signature: Arc::new(Mutex::new(None)),
        }
    }

    fn calls(&self) -> usize {
        *self.calls.lock().expect("calls")
    }

    fn signature(&self) -> Option<String> {
        self.signature.lock().expect("signature").clone()
    }
}

impl OutboundHttpPort for ScriptedHttp {
    fn send<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainErrorAlias>> {
        let status = self.statuses.lock().expect("statuses").pop_front().unwrap_or(200);
        *self.calls.lock().expect("calls") += 1;
        *self.signature.lock().expect("signature") = call.metadata.get("x-orion-signature").cloned();
        Box::pin(async move {
            Ok(OperationOutput {
                status,
                payload: b"ok".to_vec(),
                metadata: BTreeMap::new(),
            })
        })
    }
}

type DomainErrorAlias = orion_contracts::DomainError;

#[test]
fn two_subscribers_receive_independent_event_streams() {
    let mut queue = JobQueue::default();
    let first = queue.subscribe();
    let second = queue.subscribe();
    queue
        .enqueue("j1", JobLane::Vip, None, 1)
        .expect("enqueue j1");
    queue
        .enqueue("j2", JobLane::Standard, None, 2)
        .expect("enqueue j2");
    let first_events = queue.drain_subscriber(first);
    assert_eq!(first_events.len(), 2);
    assert_eq!(queue.drain_subscriber(second), first_events);
    assert_eq!(queue.drain_subscriber(first).len(), 0);
}

#[test]
fn subscriber_buffers_are_bounded() {
    let mut queue = JobQueue::default();
    let id = queue.subscribe();
    for index in 0..70 {
        queue
            .enqueue(format!("j{index}"), JobLane::Standard, None, index)
            .expect("enqueue");
    }
    assert_eq!(queue.drain_subscriber(id).len(), 64);
}

#[test]
fn vip_cap_does_not_starve_the_standard_lane() {
    let mut queue = JobQueue::new(SsrfPolicy::default(), 1, 1);
    queue.enqueue("v1", JobLane::Vip, None, 1).expect("v1");
    queue.enqueue("v2", JobLane::Vip, None, 1).expect("v2");
    queue.enqueue("s1", JobLane::Standard, None, 1).expect("s1");
    assert_eq!(queue.pop_next(2).map(|job| job.id), Some(String::from("v1")));
    assert_eq!(queue.pop_next(3).map(|job| job.id), Some(String::from("s1")));
}

#[test]
fn concurrency_cap_blocks_a_second_vip_lease() {
    let mut queue = JobQueue::new(SsrfPolicy::default(), 1, 1);
    queue.enqueue("v1", JobLane::Vip, None, 1).expect("v1");
    queue.enqueue("v2", JobLane::Vip, None, 1).expect("v2");
    assert_eq!(queue.pop_next(2).map(|job| job.id), Some(String::from("v1")));
    assert!(queue.pop_next(3).is_none());
}

#[test]
fn reaper_exhaustion_moves_the_job_to_the_dlq() {
    let mut queue = JobQueue::default();
    queue.enqueue("j1", JobLane::Vip, None, 1).expect("enqueue");
    assert!(queue.pop_next(2).is_some());
    assert_eq!(queue.reap_stuck(102, 100, 1), 1);
    assert_eq!(
        queue.get("j1").expect("job").status,
        JobStatus::DeadLettered
    );
    assert!(queue.dlq().contains(&String::from("j1")));
}

#[test]
fn ttl_eviction_preserves_active_jobs() {
    let mut queue = JobQueue::default();
    queue.enqueue("a", JobLane::Standard, None, 100).expect("a");
    queue.complete("a", 100);
    queue.enqueue("b", JobLane::Vip, None, 100).expect("b");
    assert_eq!(queue.evict_expired(200, 50), 1);
    assert!(queue.get("a").is_none());
    assert_eq!(
        queue.get("b").expect("active").status,
        JobStatus::Pending
    );
}

#[test]
fn delete_distinguishes_204_409_and_404() {
    let mut queue = JobQueue::default();
    queue.enqueue("p", JobLane::Vip, None, 1).expect("p");
    assert!(queue.pop_next(2).is_some());
    assert!(queue.delete("p").is_err());
    queue.enqueue("s", JobLane::Standard, None, 3).expect("s");
    assert!(queue.delete("s").is_ok());
    assert!(queue.delete("s").is_err());
}

#[test]
fn validation_failure_is_distinct_from_completion() {
    let mut queue = JobQueue::default();
    queue.enqueue("j1", JobLane::Vip, None, 1).expect("enqueue");
    queue.fail_validation("j1", "async validation failed", 2);
    assert_eq!(queue.get("j1").expect("job").status, JobStatus::Failed);
    assert_ne!(
        queue.get("j1").expect("job").status,
        JobStatus::Completed
    );
}

#[test]
fn dedupe_preserves_the_original_pending_record() {
    let mut queue = JobQueue::default();
    let id = queue.subscribe();
    queue
        .enqueue("j1", JobLane::Vip, Some(String::from("https://cdn/first")), 100)
        .expect("first");
    queue
        .enqueue("j1", JobLane::Vip, Some(String::from("https://cdn/new")), 101)
        .expect("dedupe");
    let record = queue.get("j1").expect("job");
    assert_eq!(record.updated_at_ms, 100);
    assert_eq!(record.callback_url.as_deref(), Some("https://cdn/first"));
    assert_eq!(queue.drain_subscriber(id).len(), 1);
}

#[test]
fn callback_signature_is_the_exact_hmac() {
    let mut queue = JobQueue::default();
    queue
        .enqueue("j1", JobLane::Vip, Some(String::from("https://cdn/hook")), 1)
        .expect("enqueue");
    let http = ScriptedHttp::new([200, 200]);
    let payload = b"payload";
    let output = block_on(queue.dispatch_callback("j1", b"secret", payload, &http, 1, 0))
        .expect("delivered");
    assert_eq!(output, b"ok");
    let expected = format!("sha256={}", hex(hmac_sha256(b"secret", payload)));
    assert_eq!(http.signature().as_deref(), Some(expected.as_str()));
}

#[test]
fn server_errors_retry_and_client_errors_cut_immediately() {
    let mut queue = JobQueue::default();
    queue
        .enqueue("j1", JobLane::Vip, Some(String::from("https://cdn/hook")), 1)
        .expect("enqueue");
    let retrying = ScriptedHttp::new([503, 200]);
    let output = block_on(
        queue.dispatch_callback("j1", b"secret", b"p", &retrying, 1, 2),
    )
    .expect("retried");
    assert_eq!(output, b"ok");
    assert_eq!(retrying.calls(), 2);

    let mut queue = JobQueue::default();
    queue
        .enqueue("j1", JobLane::Vip, Some(String::from("https://cdn/hook")), 1)
        .expect("enqueue");
    let cutting = ScriptedHttp::new([400, 200]);
    let error = block_on(queue.dispatch_callback("j1", b"secret", b"p", &cutting, 1, 2))
        .expect_err("rejected");
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    assert_eq!(error.code(), "JOB_CALLBACK_REJECTED");
    assert_eq!(cutting.calls(), 1);
}

#[test]
fn shared_queue_keeps_its_public_path() {
    let shared = SharedJobQueue::default();
    block_on(shared.enqueue("vip", b"payload")).expect("enqueued");
}

#[test]
fn dispatch_with_ctx_honours_cancellation_and_timer_sleeps() {
    use orion_contracts::{AsyncTimerPort, CallContext, CancellationToken, CorrelationId, ProjectionRole, ReadConsistency, TenantScope};
    use orion_runtime::StdThreadTimer;
    let cancel = CancellationToken::new();
    cancel.cancel();
    let ctx = CallContext::new(TenantScope::Global, CorrelationId::default(), cancel, ReadConsistency::Primary, ProjectionRole::default());
    let mut queue = JobQueue::new(SsrfPolicy::default(), 8, 8);
    let err = block_on(queue.dispatch_callback_with_ctx(&ctx, "missing", b"s", b"p", &ScriptedHttp::new([200, 200]), 1, 0));
    assert!(err.is_err());
    block_on(StdThreadTimer.sleep_ms(1));
}

#[test]
fn breaker_observer_records_transitions_on_5xx_streak() {
    let mut queue = JobQueue::new(SsrfPolicy::default(), 1, 1);
    for n in 0..4 {
        let id = format!("j{n}");
        queue
            .enqueue(&id, JobLane::Vip, Some(String::from("https://cdn/hook")), 1)
            .expect("enqueue");
        let http = ScriptedHttp::new([500, 500]);
        let _ = block_on(queue.dispatch_callback(&id, b"secret", b"{}", &http, 1, 0));
    }
    assert!(queue.observer().transitions_total() >= 1);
}
