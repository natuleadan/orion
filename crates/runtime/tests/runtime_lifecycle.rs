//! Lifecycle, DI scopes, bounded channel, cron, and corpus replay tests for `orion-runtime`.

use std::any::TypeId;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use orion_contracts::{BoxFuture, DistributedLockPort, DomainError, Priority};
use orion_runtime::{
    CronExpr, TopicBus, JobLane, JobQueue, LatestValueChannel, LifecycleHook, ModuleCondition,
    ModuleGraph, PipelineStage, RuntimeError, Scheduler, Scope, SeqReconciler, ProviderCatalog,
    TieredCache, TwoLaneQueue, fuzz_parse_cron,
};

#[derive(Debug)]
struct SingletonSvc;
#[derive(Debug)]
struct RequestSvc;
#[derive(Debug)]
struct CounterSvc(usize);

#[test]
fn lifecycle_hooks_di_scopes_cycle_detection_and_reverse_teardown() {
    assert!(PipelineStage::Ingress < PipelineStage::Egress);
    assert_ne!(LifecycleHook::OnModuleConfigure, LifecycleHook::AfterShutdown);

    let mut di = ProviderCatalog::new();
    let seq = AtomicUsize::new(0);
    di.register(Scope::Singleton, vec![TypeId::of::<RequestSvc>()], || SingletonSvc);
    di.register(Scope::RequestScope, vec![], || RequestSvc);
    assert_eq!(di.validate_scopes(), Err(RuntimeError::SingletonRequestCapture));

    let mut di_ok = ProviderCatalog::new();
    di_ok.register(Scope::Transient, vec![], move || {
        CounterSvc(seq.fetch_add(1, Ordering::Relaxed))
    });
    let a = di_ok.try_resolve::<CounterSvc>().expect("transient a");
    let b = di_ok.try_resolve::<CounterSvc>().expect("transient b");
    assert_ne!(a.0, b.0);
    assert!(di_ok.try_resolve::<SingletonSvc>().is_none());

    let mut graph = ModuleGraph::new();
    graph.add_module("db", vec![]);
    graph.add_module("auth", vec!["db"]);
    graph.declare_conditional(ModuleCondition::Disabled, "disabled", vec!["auth"]);
    let order = graph.boot_order().expect("dag");
    assert_eq!(order, vec!["db", "auth"]);

    let rev = graph.begin_shutdown().expect("first shutdown");
    assert_eq!(rev, vec!["auth", "db"]);
    assert_eq!(graph.begin_shutdown(), None);

    let mut cyclic = ModuleGraph::new();
    cyclic.add_module("a", vec!["b"]);
    cyclic.add_module("b", vec!["a"]);
    assert_eq!(cyclic.boot_order(), Err(RuntimeError::DiCycleDetected));
}

#[test]
fn latest_value_two_lane_seq_reconciler_and_cron_impossible_dates() {
    let mut latest = LatestValueChannel::new();
    latest.publish(1);
    latest.publish(2);
    assert_eq!(latest.take(), Some(2));
    assert_eq!(latest.take(), None);

    let mut q = TwoLaneQueue::new(2);
    q.push(Priority::Normal, "n1").expect("n1");
    q.push(Priority::Emergency, "e1").expect("e1");
    assert_eq!(q.pop(), Some("e1"));
    assert_eq!(q.pop(), Some("n1"));

    let mut rec = SeqReconciler::new();
    assert!(rec.accept(10));
    assert!(!rec.accept(9));
    assert!(!rec.accept(10));
    assert!(rec.accept(11));

    assert!(CronExpr::parse("*/5 * * * *").is_ok());
    assert_eq!(CronExpr::parse("0 0 31 2 *"), Err(RuntimeError::InvalidCronExpr));
    assert_eq!(CronExpr::parse("0 0 31 4 *"), Err(RuntimeError::InvalidCronExpr));
}

#[test]
fn replay_frozen_cron_corpus_without_panics() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/cron");
    let mut count = 0_usize;
    for entry in fs::read_dir(&dir).expect("corpus/cron").flatten() {
        if entry.path().is_file() {
            let bytes = fs::read(entry.path()).expect("seed");
            fuzz_parse_cron(&bytes);
            count += 1;
        }
    }
    assert!(count >= 4, "corpus/cron must have at least 4 seeds");
}

struct StubLock;

impl DistributedLockPort for StubLock {
    fn try_acquire<'a>(
        &'a self,
        _resource: &'a str,
        _ttl_ms: u64,
    ) -> BoxFuture<'a, Result<Option<u64>, DomainError>> {
        Box::pin(async { Ok(Some(1)) })
    }

    fn release<'a>(
        &'a self,
        _resource: &'a str,
        _fencing_token: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async { Ok(()) })
    }
}

fn poll_ready_once<F: std::future::Future>(fut: F) -> F::Output {
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    let mut pinned = std::pin::pin!(fut);
    match pinned.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(out) => out,
        std::task::Poll::Pending => panic!("expected immediate ready future"),
    }
}

#[test]
fn job_queue_event_bus_scheduler_and_l1_tiered_cache() {
    let mut jq = JobQueue::new();
    jq.enqueue("j1", JobLane::Standard, b"std".to_vec(), None)
        .expect("std");
    jq.enqueue("j2", JobLane::Vip, b"vip".to_vec(), None)
        .expect("vip");
    assert_eq!(jq.pop_next().expect("vip first").id, "j2");
    assert!(
        jq.enqueue("j2", JobLane::Vip, b"dup".to_vec(), None)
            .is_err()
    );
    assert!(
        jq.enqueue(
            "j3",
            JobLane::Standard,
            b"bad".to_vec(),
            Some(String::from("http://127.0.0.1/cb"))
        )
        .is_err()
    );
    jq.move_to_dlq("j2");
    assert_eq!(jq.dlq(), ["j2"]);

    let mut bus = TopicBus::new();
    bus.publish("orders.created", b"{}".to_vec());
    bus.push_dlq("orders.failed", b"{}".to_vec());
    assert_eq!(bus.dlq().len(), 1);

    let mut sched = Scheduler::new();
    assert!(
        poll_ready_once(sched.trigger_no_catchup("cleanup", 10, &StubLock)).expect("slot 10")
    );
    assert!(
        !poll_ready_once(sched.trigger_no_catchup("cleanup", 10, &StubLock)).expect("dedup slot 10")
    );

    let cache = TieredCache::l1_only();
    poll_ready_once(cache.set("k", b"v", 60_000)).expect("set");
    assert_eq!(
        poll_ready_once(cache.get("k")).expect("get"),
        Some(b"v".to_vec())
    );
}
