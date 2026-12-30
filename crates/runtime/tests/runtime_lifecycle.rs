//! Lifecycle, DI scopes, bounded channel, cron, and corpus replay tests for `orion-runtime`.

use std::any::TypeId;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use orion_contracts::test_util::Xoshiro256StarStar;
use orion_contracts::{
    BoxFuture, CorrelationId, DistributedLockPort, DomainError, Priority, SecurityAuditEvent,
    SecurityAuditKind, StreamFrame, StreamFrameKind, Timestamp,
};
use orion_runtime::{
    ALL_HOOKS, CronExpr, TopicBus, HookRegistry, InMemoryCacheStore, JobLane, JobQueue,
    LatestValueChannel, LifecycleEvent, ModuleCondition, ModuleGraph, OrionPlugin, PipelineStage,
    ExtensionFault, ExtensionCatalog, QueuePolicy, RuntimeError, Scheduler, Scope, SecurityAuditLog,
    SeqReconciler, ProviderCatalog, SlowConsumerPolicy, TieredCache, TwoLaneQueue,
    fuzz_parse_cron,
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
    assert_ne!(LifecycleEvent::ModuleConfigured, LifecycleEvent::ShutdownComplete);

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

    let mut volatile = TwoLaneQueue::new(1);
    volatile.push(Priority::Normal, "old").expect("old");
    assert_eq!(
        volatile.push_with_policy(Priority::Bulk, "blocked", QueuePolicy::FailFast),
        Err(RuntimeError::QueueFull)
    );
    volatile
        .push_with_policy(Priority::Bulk, "fresh", QueuePolicy::DropOldest)
        .expect("compact");
    assert_eq!(volatile.pop(), Some("fresh"));
    assert_eq!(volatile.pop(), None);
    volatile
        .push_with_policy(Priority::Control, "control", QueuePolicy::DropOldest)
        .expect("reliable lane");
    assert_eq!(volatile.pop(), Some("control"));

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
fn replay_frozen_cron_corpus_with_assertions() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/cron");
    let mut count = 0_usize;
    let mut parsed_ok = 0_usize;
    let mut rejected = 0_usize;
    for entry in fs::read_dir(&dir).expect("corpus/cron").flatten() {
        if entry.path().is_file() {
            let bytes = fs::read(entry.path()).expect("seed");
            fuzz_parse_cron(&bytes);
            if let Ok(s) = core::str::from_utf8(&bytes) {
                if CronExpr::parse(s.trim()).is_ok() {
                    parsed_ok += 1;
                } else {
                    rejected += 1;
                }
            }
            count += 1;
        }
    }
    assert!(count >= 4, "corpus/cron must have at least 4 seeds");
    assert!(parsed_ok >= 1 && rejected >= 1, "corpus/cron must include valid and invalid seeds");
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
    let mut jq = JobQueue::default();
    jq.enqueue("j1", JobLane::Standard, None, 100)
        .expect("std");
    jq.enqueue("j2", JobLane::Vip, None, 100)
        .expect("vip");
    assert_eq!(jq.pop_next(101).expect("vip first").id, "j2");
    assert!(
        jq.enqueue("j2", JobLane::Vip, None, 102)
            .is_err()
    );
    assert!(
        jq.enqueue(
            "j3",
            JobLane::Standard,
            Some(String::from("http://127.0.0.1/cb")),
            102,
        )
        .is_err()
    );
    jq.move_to_dlq("j2", 103);
    assert_eq!(jq.dlq(), &["j2"]);

    let mut bus = TopicBus::default();
    bus.publish("orders.created", b"{}").expect("publish");
    bus.push_dlq("orders.failed", b"{}".to_vec());
    assert_eq!(bus.dlq().len(), 1);

    let mut sched = Scheduler::new();
    assert!(
        poll_ready_once(sched.trigger_no_catchup("cleanup", 10, &StubLock)).expect("slot 10")
    );
    assert!(
        !poll_ready_once(sched.trigger_no_catchup("cleanup", 10, &StubLock)).expect("dedup slot 10")
    );

    let cache = TieredCache::l1_only(InMemoryCacheStore::new());
    poll_ready_once(cache.set("k", b"v", 60_000)).expect("set");
    assert_eq!(
        poll_ready_once(cache.get("k")).expect("get"),
        Some(b"v".to_vec())
    );
}

#[derive(Debug)]
struct RecordingPlugin {
    name: &'static str,
    configure_result: Result<(), ExtensionFault>,
    register_result: Result<(), ExtensionFault>,
    log: Arc<Mutex<Vec<String>>>,
}

impl OrionPlugin for RecordingPlugin {
    fn name(&self) -> &'static str {
        self.name
    }

    fn configure(&self) -> Result<(), ExtensionFault> {
        if let Ok(mut log) = self.log.lock() {
            log.push(format!("{}:configure", self.name));
        }
        self.configure_result
    }

    fn register(&self) -> Result<(), ExtensionFault> {
        if let Ok(mut log) = self.log.lock() {
            log.push(format!("{}:register", self.name));
        }
        self.register_result
    }

    fn shutdown(&self) {
        self.log
            .lock()
            .expect("plugin log lock")
            .push(format!("{}:shutdown", self.name));
    }
}

#[test]
fn hooks_dispatch_in_canonical_sequence() {
    let mut registry = HookRegistry::new();
    let seen: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
    let subscriptions = [
        ("configure", LifecycleEvent::ModuleConfigured),
        ("init", LifecycleEvent::ModuleInitialized),
        ("ready", LifecycleEvent::ListenerReady),
        ("destroy", LifecycleEvent::ModuleTeardown),
        ("after", LifecycleEvent::ShutdownComplete),
    ];
    for (id, hook) in subscriptions {
        let seen = Arc::clone(&seen);
        registry.subscribe(id, hook, move |_| {
            seen.lock().expect("hook log lock").push(id);
        });
    }
    let startup: Vec<&str> = registry
        .startup()
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert_eq!(startup, vec!["configure", "init", "ready"]);
    let shutdown: Vec<&str> = registry
        .shutdown()
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert_eq!(shutdown, vec!["destroy", "after"]);
}

#[test]
fn all_hooks_dispatch_in_canonical_order_under_fixed_seed() {
    const IDS: [&str; 20] = [
        "h00", "h01", "h02", "h03", "h04", "h05", "h06", "h07", "h08", "h09", "h10", "h11", "h12",
        "h13", "h14", "h15", "h16", "h17", "h18", "h19",
    ];
    const EXPECTED_ORDER: [LifecycleEvent; 20] = [
        LifecycleEvent::ModuleConfigured,
        LifecycleEvent::ModulesAsyncInitialized,
        LifecycleEvent::ModuleInitialized,
        LifecycleEvent::ApplicationBooted,
        LifecycleEvent::ListenerReady,
        LifecycleEvent::RequestOpened,
        LifecycleEvent::RequestFaulted,
        LifecycleEvent::RequestAborted,
        LifecycleEvent::AccessRefused { guard: orion_runtime::GuardRef::Named(String::new()) },
        LifecycleEvent::RequestClosed,
        LifecycleEvent::PreShutdown,
        LifecycleEvent::ModuleTeardown,
        LifecycleEvent::ApplicationStopped,
        LifecycleEvent::ShutdownComplete,
        LifecycleEvent::ModuleLoaded,
        LifecycleEvent::ModuleUnloaded,
        LifecycleEvent::RouteDeclared,
        LifecycleEvent::RouteNamed,
        LifecycleEvent::GroupDeclared,
        LifecycleEvent::MountDeclared,
    ];
    assert_eq!(ALL_HOOKS, EXPECTED_ORDER);
    assert_eq!(ALL_HOOKS.len(), IDS.len());
    let mut rng = Xoshiro256StarStar::from_env_or_default(0x15_0000_0001);
    for _ in 0..128 {
        let mut registry = HookRegistry::new();
        let mut expected = Vec::new();
        for (id, hook) in IDS.iter().zip(ALL_HOOKS) {
            if rng.next_bool() {
                registry.subscribe(id, hook, |_| {});
                expected.push(*id);
            }
        }
        let fired: Vec<&str> = ALL_HOOKS
            .iter()
            .flat_map(|hook| registry.emit(hook))
            .collect();
        assert_eq!(fired, expected);
    }
}

#[test]
fn plugin_boot_rolls_back_fatal_and_skips_degradable() {
    let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let mut registry = ExtensionCatalog::new();
    registry.add(Arc::new(RecordingPlugin {
        name: "core",
        configure_result: Ok(()),
        register_result: Ok(()),
        log: Arc::clone(&log),
    }));
    registry.add(Arc::new(RecordingPlugin {
        name: "core2",
        configure_result: Ok(()),
        register_result: Ok(()),
        log: Arc::clone(&log),
    }));
    registry.add(Arc::new(RecordingPlugin {
        name: "broken",
        configure_result: Ok(()),
        register_result: Err(ExtensionFault::Fatal),
        log: Arc::clone(&log),
    }));
    assert_eq!(registry.boot(), Err(RuntimeError::PluginFatal));
    assert_eq!(
        log.lock().expect("fatal log").as_slice(),
        [
            "core:configure",
            "core:register",
            "core2:configure",
            "core2:register",
            "broken:configure",
            "broken:register",
            "core2:shutdown",
            "core:shutdown",
        ]
    );
    registry.shutdown();
    assert_eq!(log.lock().expect("idempotent log").len(), 8);
    assert_eq!(registry.boot(), Err(RuntimeError::PluginFatal));
    assert_eq!(log.lock().expect("terminal failure log").len(), 8);

    let degraded_log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let mut degraded = ExtensionCatalog::new();
    degraded.add(Arc::new(RecordingPlugin {
        name: "optional",
        configure_result: Err(ExtensionFault::Degradable),
        register_result: Ok(()),
        log: Arc::clone(&degraded_log),
    }));
    degraded.add(Arc::new(RecordingPlugin {
        name: "required",
        configure_result: Ok(()),
        register_result: Ok(()),
        log: Arc::clone(&degraded_log),
    }));
    assert!(degraded.boot().is_ok());
    assert_eq!(
        degraded_log.lock().expect("degraded log").as_slice(),
        ["optional:configure", "required:configure", "required:register"]
    );
    degraded.shutdown();
    assert_eq!(
        degraded_log.lock().expect("degraded shutdown").last().map(String::as_str),
        Some("required:shutdown")
    );
    assert_eq!(degraded.boot(), Err(RuntimeError::ShutdownTriggered));
}

#[test]
fn seq_reconciler_acceptance_is_strictly_monotonic_under_fixed_seed() {
    let mut rng = Xoshiro256StarStar::from_env_or_default(0x5e_0000_0001);
    for _ in 0..128 {
        let mut reconciler = SeqReconciler::new();
        let mut highest: Option<u64> = None;
        for _ in 0..32 {
            let candidate = rng.gen_u64_below(64);
            let accepted = reconciler.accept(candidate);
            assert_eq!(
                accepted,
                highest.is_none_or(|previous| candidate > previous),
                "candidate {candidate} after {highest:?}"
            );
            if accepted {
                highest = Some(candidate);
            }
        }
    }
}

#[test]
fn lazy_modules_are_activated_on_demand() {
    let mut graph = ModuleGraph::new();
    graph.add_module("db", vec![]);
    graph.declare_deferred("reporting", vec!["db"]);
    assert_eq!(graph.boot_order().expect("base dag"), vec!["db"]);
    assert_eq!(graph.activate_lazy("reporting"), Ok(()));
    assert_eq!(graph.activate_lazy("missing"), Err(RuntimeError::ProviderNotFound));
    assert_eq!(graph.boot_order().expect("expanded dag"), vec!["db", "reporting"]);
}

#[test]
fn stream_frames_reconcile_maximum_sequence_without_dedup() {
    let frame = StreamFrame {
        stream_id: 7,
        seq: u64::MAX,
        timestamp_ms: 1_700_000_000_000,
        kind: StreamFrameKind::Data,
        priority: Priority::Bulk,
        payload: 42_u64,
    };
    assert_eq!(frame.timestamp_ms, 1_700_000_000_000);
    assert_eq!(frame.payload, 42);
    let mut reconciler = SeqReconciler::new();
    assert!(reconciler.accept(frame.seq));
    assert!(!reconciler.accept(frame.seq));
    assert!(!reconciler.accept(frame.seq - 1));
}

#[test]
fn audit_events_are_neutral_chained_and_atomically_emitted() {
    let mut bus = TopicBus::new(4);
    bus.subscribe("audit-sink", "security.audit", 8, SlowConsumerPolicy::DropOldest);
    let event = SecurityAuditEvent::new(
        SecurityAuditKind::AccessRefused,
        Timestamp::from_unix_millis(1_700_000_000_000),
        CorrelationId::default(),
        [7_u8; 32],
        "GUARD_DENIED",
    );
    let hostile = "alice@example.com 203.0.113.9\r\nroot\x1b[31m\0";
    let mut log = SecurityAuditLog::new();
    let head = log.record(&mut bus, &event, hostile).expect("audit record");

    let emitted = bus.poll_subscriber("audit-sink");
    assert_eq!(emitted.len(), 1);
    assert_eq!(emitted[0].topic, "security.audit");
    let payload = emitted[0].payload.clone();
    let line = String::from_utf8(payload.clone()).expect("utf8 audit line");
    assert!(line.starts_with("event=access_refused "));
    assert!(!line.contains("alice@example.com"));
    assert!(!line.contains("203.0.113.9"));
    assert!(line.bytes().all(|byte| byte >= 0x20 && byte != 0x7f));
    assert_eq!(log.records(), std::slice::from_ref(&payload));
    assert_eq!(log.head(), head);
    assert_eq!(log.len(), 1);
    assert!(log.verify(log.records()).is_ok());
    let mut tampered = payload;
    tampered.push(b'x');
    assert!(log.verify(&[tampered]).is_err());

    let clean_pii = "203.0.113.9 john.doe";
    let second_head = log.record(&mut bus, &event, clean_pii).expect("clean PII record");
    let second_line = String::from_utf8(bus.poll_subscriber("audit-sink")[0].payload.clone())
        .expect("utf8 audit line");
    assert!(!second_line.contains("203.0.113.9"));
    assert!(!second_line.contains("john.doe"));
    let detail_field = second_line
        .split_whitespace()
        .find(|field| field.starts_with("detail="))
        .expect("detail field");
    assert_eq!(detail_field.len(), 7 + 64);
    assert!(detail_field[7..].bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_ne!(second_head, head);

    let mut blocked = TopicBus::new(4);
    blocked.subscribe("blocker", "security.audit", 1, SlowConsumerPolicy::Block);
    blocked.subscribe("observer", "*", 8, SlowConsumerPolicy::DropOldest);
    blocked.publish("security.audit", b"fill").expect("fill blocker");
    assert_eq!(blocked.poll_subscriber("observer").len(), 1);
    assert_eq!(log.record(&mut blocked, &event, "ok").unwrap_err(), RuntimeError::QueueFull);
    assert_eq!(log.len(), 2);
    assert_eq!(blocked.poll_subscriber("observer").len(), 0);

    let mut unrelated = TopicBus::new(4);
    unrelated.subscribe("orders", "orders.created", 1, SlowConsumerPolicy::Block);
    unrelated.publish("orders.created", b"fill").expect("fill unrelated");
    assert!(log.record(&mut unrelated, &event, "ok").is_ok());
    assert_eq!(log.len(), 3);
}

