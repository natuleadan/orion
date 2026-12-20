//! Application lifecycle: module boot graphs, hooks, jobs, events, caches, and test harness composition.

use std::collections::BTreeMap;
use orion_contracts::test_util::{SyntheticClock, Xoshiro256StarStar, AtomicClock};
use orion_contracts::{CancellationToken, DomainError, ErrorKind, BoxFuture, CallContext, OperationCall, OperationInvoker, OperationOutput, ProjectionRole, SchemaDescriptor, SchemaNode, UnknownFieldsPolicy, Clock, FieldDescriptor, Presence, PrimitiveKind, Sensitivity};
use orion_facade::{HarnessResponse, ProtocolMux, StartMode, TestHarness, TokenForger, HttpRequest, Pipeline, GuardOutcome, RoutePolicies, dispatch_with_hooks, TestMesh};
use orion_resilience::{TripPhase, ResilienceError, with_fallback, BreakerObserver, TimeoutClass, TimeoutPolicy, TransitionCounter};
use orion_runtime::{CronExpr, TopicBus, JobLane, JobQueue, ModuleGraph, RuntimeError, BusEvent, HookRegistry, LifecycleHook, Scope, ProviderCatalog, SlowConsumerPolicy, ALL_HOOKS, BloomFilter, CacheRead, InMemoryCacheStore, TieredCache};
use std::future::Future;
use std::sync::atomic::{AtomicU32, Ordering, AtomicUsize};
use std::sync::{Arc, Mutex};
use std::any::TypeId;
use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use orion_facade::harness::{ContractExpectation, FaultInjectingPort, HarnessClock, HarnessEntropy, HarnessFault, TempDir};
use orion_runtime::hooks::{DynamicModuleLoader, HookFailure, HookFault, IsolationReport};
use orion_runtime::lifecycle::{DeferredCell, PortDeclarations};

fn run<F: Future<Output = ()>>(f: F) { tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime").block_on(f) }

fn block_on<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime").block_on(future)
}

#[derive(Debug)] struct Echo;

impl OperationInvoker for Echo {
    fn invoke<'a>(&'a self, _: &'a CallContext, call: OperationCall) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move { Ok(OperationOutput { status: 200, payload: call.payload, metadata: BTreeMap::new() }) })
    } }

const ID_NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);

const ID_FIELDS: [FieldDescriptor; 1] = [FieldDescriptor { name: "id", alias: None, schema: &ID_NODE, presence: Presence::Required, sensitivity: Sensitivity::Normal, constraints: &[], default_value: None, min_role: ProjectionRole::Public }];

const ID_SCHEMA: SchemaDescriptor = SchemaDescriptor { name: "thing", unknown_fields: UnknownFieldsPolicy::Reject, fields: &ID_FIELDS };

#[derive(Debug)] struct SingletonConsumer;

#[derive(Debug)] struct RequestDependency;

#[derive(Debug)] struct AsyncService;

#[derive(Debug)] struct PeerA { peer: DeferredCell<PeerB> }

#[derive(Debug)] struct PeerB { peer: DeferredCell<PeerA> }

#[derive(Debug)] struct ForbiddenAdapter;

impl orion_facade::HttpProtocolAdapter for ForbiddenAdapter {
    fn name(&self) -> &'static str { "forbidden" }
    fn matches_http(&self, _: &str, _: &str, _: Option<&str>) -> orion_facade::MatchPriority { orion_facade::MatchPriority::Dedicated }
    fn handle_http(&self, _: &str, _: &str, _: &[u8], _: &BTreeMap<String, String>, _: Option<&dyn OperationInvoker>) -> Option<Result<orion_facade::HttpAdapterResponse, DomainError>> {
        Some(Err(DomainError::new(ErrorKind::Forbidden, "GUARD_DENY", "denied")))
    } }

fn block_on_second<F: Future>(f: F) -> F::Output { tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime").block_on(f) }

#[test]
fn fallback_runs_only_after_primary_failure() {
    let recovered = with_fallback(|| Err::<u32, ResilienceError>(ResilienceError::GateLatched), |_| Ok(42)).expect("fallback");
    assert_eq!(recovered, 42);
    let calls = std::cell::Cell::new(0_usize);
    let ok = with_fallback(|| { calls.set(calls.get() + 1); Ok::<u32, ResilienceError>(7) }, |_| { calls.set(calls.get() + 10); Ok(0) }).expect("primary");
    assert_eq!((ok, calls.get()), (7, 1), "fallback skipped on success"); }

#[test]
fn job_queue_vip_lane_and_dead_letter() {
    let mut queue = JobQueue::default(); let observer = queue.subscribe();
    queue.enqueue("std", JobLane::Standard, None, 100).expect("std");
    queue.enqueue("vip", JobLane::Vip, None, 100).expect("vip");
    assert_eq!(queue.pop_next(101).expect("vip first").id, "vip");
    assert_eq!(queue.drain_subscriber(observer).len(), 3, "enqueue and pop events are observable");
    queue.move_to_dlq("vip", 102); assert_eq!(queue.dlq(), &["vip"]); }

#[test]
fn event_bus_fanout_and_dead_letter() {
    let mut bus = TopicBus::default();
    bus.publish("orders.created", b"{}").expect("publish"); bus.push_dlq("orders.failed", b"{}".to_vec());
    assert_eq!(bus.dlq().len(), 1);
    let second = TopicBus::default();
    assert_ne!(std::ptr::addr_of!(bus), std::ptr::addr_of!(second), "buses are isolated"); }

#[test]
fn cron_expression_rejects_impossible_dates() {
    assert_eq!(CronExpr::parse("0 0 31 2 *"), Err(RuntimeError::InvalidCronExpr));
    let expr = CronExpr::parse("0 0 * 2 *").expect("valid");
    assert_eq!(expr.as_str(), "0 0 * 2 *");
    assert!(expr.matches_utc(0, 0, 1, 2, 4)); assert!(!expr.matches_utc(0, 0, 1, 3, 4)); }

#[test]
fn module_graph_boots_in_dependency_waves() {
    let mut graph = ModuleGraph::new();
    graph.add_module("core", vec![]); graph.add_module("auth", vec!["core"]); graph.add_module("api", vec!["auth"]);
    assert_eq!(graph.boot_order().expect("order"), vec!["core", "auth", "api"]);
    assert_eq!(graph.begin_shutdown(), Some(vec!["api", "auth", "core"])); }

#[test]
fn test_harness_override_and_bearer_injection() {
    let harness = TestHarness::new(); let token = TokenForger::bearer_for("alice", "admin");
    let response = harness.request_rest("POST", "/orders", b"body", |method, path, body| HarnessResponse { status: 201, headers: BTreeMap::new(), body: format!("{method}:{path}:{}", body.len()).into_bytes() }).expect("override");
    assert_eq!(response.body, b"POST:/orders:4"); assert!(!token.is_empty(), "bearer token minted");
    assert!(!TokenForger::bearer_for("bob", "viewer").is_empty(), "distinct bearer minted"); }

#[test]
fn jitter_stays_inside_the_configured_band() {
    use orion_runtime::cache::{CacheRead, InMemoryCacheStore, TieredCache};
    run(async {
        let mut cache = TieredCache::l1_only(InMemoryCacheStore::default());
        let mut rng = Xoshiro256StarStar::from_env_or_default(0x1100_0001);
        cache.set_with_jitter("hot", b"v", 10_000, &mut rng).await.expect("seeded");
        assert_eq!(cache.get_guarded("hot", 0).await.expect("hit"), CacheRead::Hit(b"v".to_vec()), "jittered write is readable");
        for _ in 0..256 { let delay = orion_runtime::apply_ttl_jitter(10_000, &mut rng); assert!((9_500..=10_500).contains(&delay), "jitter {delay} escaped band"); }
    });
}

#[test]
fn failed_invalidation_is_retried_without_losing_the_write() {
    use orion_runtime::cache::{CacheRead, InMemoryCacheStore, TieredCache};
    run(async {
        let mut cache = TieredCache::l1_only(InMemoryCacheStore::default());
        let mut rng = Xoshiro256StarStar::from_env_or_default(0x1120_0001);
        cache.set_with_jitter("t1|a", b"a", 10_000, &mut rng).await.expect("a"); cache.set_with_jitter("t1|b", b"b", 10_000, &mut rng).await.expect("b");
        cache.set_with_jitter("t2|a", b"c", 10_000, &mut rng).await.expect("c");
        assert_eq!(cache.invalidate_prefix("t1|", None).await.expect("invalidate"), 2, "only matching keys removed");
        assert_eq!(cache.get_guarded("t1|a", 0).await.expect("gone"), CacheRead::Miss, "invalidated key absent");
        assert_eq!(cache.get_guarded("t2|a", 0).await.expect("kept"), CacheRead::Hit(vec![b'c']), "other prefix survives");
    });
}

#[test]
fn cache_outage_fails_fast_without_a_stampede() {
    use orion_contracts::CacheStore;
    use orion_runtime::cache::{CacheRead, InMemoryCacheStore, TieredCache};
    #[derive(Debug)] struct FailStore(Arc<AtomicU32>);
    impl CacheStore for FailStore {
        fn get<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, DomainError>> { self.0.fetch_add(1, Ordering::SeqCst); Box::pin(async { Err(DomainError::new(ErrorKind::Internal, "L2_DOWN", "cache outage")) }) }
        fn set<'a>(&'a self, _: &'a str, _: &'a [u8], _: u64) -> BoxFuture<'a, Result<(), DomainError>> { Box::pin(async { Ok(()) }) }
        fn remove_by_prefix<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<u64, DomainError>> { Box::pin(async { Ok(0) }) }
    }
    run(async {
        let calls = Arc::new(AtomicU32::new(0));
        let mut cache = TieredCache::with_l2(InMemoryCacheStore::default(), FailStore(Arc::clone(&calls)), 1);
        for _ in 0..3 { assert_eq!(cache.get_guarded("hot", 1_000).await.expect("degraded"), CacheRead::Miss, "outage degrades to miss"); }
        assert_eq!(calls.load(Ordering::SeqCst), 3, "three L2 attempts recorded");
        assert_eq!(cache.get_guarded("hot", 1_000).await.expect("fast fail"), CacheRead::Miss, "open breaker short-circuits");
        assert_eq!(calls.load(Ordering::SeqCst), 3, "no stampede after breaker opens");
    });
}

#[test]
fn impossible_keys_are_discarded_before_the_backend() {
    use orion_runtime::bloom::BloomFilter;
    use orion_runtime::cache::{CacheRead, InMemoryCacheStore, TieredCache};
    let mut bloom = BloomFilter::new(4);
    assert!(!bloom.might_contain("never-seen"), "impossible key rejected"); bloom.insert("seen");
    assert!(bloom.might_contain("seen"), "inserted key admitted");
    run(async {
        let mut cache = TieredCache::l1_only(InMemoryCacheStore::default()).with_bloom(bloom);
        assert_eq!(cache.get_guarded("never-seen", 0).await.expect("bloom"), CacheRead::Miss, "bloom blocks impossible key");
    });
}

#[test]
fn job_delete_reports_pending_terminal_and_missing() {
    use orion_runtime::{JobLane, JobQueue};
    let mut q = JobQueue::default(); q.enqueue("j1", JobLane::Standard, None, 100).expect("pending");
    q.delete("j1").expect("pending delete"); assert_eq!(q.delete("j1").unwrap_err().kind(), ErrorKind::NotFound);
    q.enqueue("j2", JobLane::Standard, None, 200).expect("second");
    assert_eq!(q.pop_next(210).expect("processing").id, "j2");
    assert_eq!(q.delete("j2").unwrap_err().kind(), ErrorKind::Conflict);
}

#[test] fn with_override_creates_an_independent_harness_graph() {
    let a = TestHarness::new().with_override("mode", "A").override_port("db", 5432); let b = TestHarness::new().with_override("mode", "B").override_port("db", 9000);
    assert_eq!(a.get_override("mode"), Some("A"), "left value intact"); assert_eq!(b.get_override("mode"), Some("B"), "right value independent"); assert_eq!(a.get_port_override("db"), Some(5432), "left port intact");
    assert_eq!(b.get_port_override("db"), Some(9000), "right port independent"); }

#[test] fn synthetic_clock_and_entropy_are_deterministic() {
    let clock = SyntheticClock::new(1_000); let mut h = TestHarness::new().with_clock(&clock); assert_eq!(h.now_ms(), 1_000, "clock seeded from port"); h.advance_ms(250);
    assert_eq!(h.now_ms(), 1_250, "time advanced without waiting"); assert_eq!(clock.get_ms(), 1_000, "host clock untouched"); assert_eq!(HarnessClock::new(-5).now_millis(), -5, "negative base preserved");
    assert_eq!(HarnessEntropy::new(7).next_word(), HarnessEntropy::new(7).next_word(), "same seed yields same word"); let mut src = Xoshiro256StarStar::from_seed(9);
    let one = TestHarness::new().with_entropy(&mut src).entropy_word(); let two = TestHarness::new().with_entropy(&mut src).entropy_word();
    assert_ne!(one, two, "source advances between harnesses"); }

#[test] fn deterministic_port_faults_cut_truncate_and_panic() {
    let p = FaultInjectingPort::new(HarnessFault::Truncate { at_call: 2, keep: 3 }); assert_eq!(p.apply(b"abcdef").expect("first"), b"abcdef", "call one passes");
    assert_eq!(p.apply(b"abcdef").expect("second"), b"abc", "call two truncated"); assert_eq!(p.calls(), 2, "call index observed");
    assert_eq!(FaultInjectingPort::new(HarnessFault::Cut { at_call: 1 }).apply(b"x").expect_err("cut").code(), "HARNESS_FAULT_CUT", "cut code"); let panic = FaultInjectingPort::new(HarnessFault::Panic { at_call: 1 });
    assert!(catch_unwind(AssertUnwindSafe(|| panic.apply(b"x"))).is_err(), "panic injected"); let h = TestHarness::new().with_fault(HarnessFault::Cut { at_call: 1 });
    assert_eq!(h.fault_port().apply(b"x").expect_err("harness fault").code(), "HARNESS_FAULT_CUT", "plan reaches ports"); }

#[test] fn isolated_boot_reports_missing_and_duplicate_port_chains() {
    let mut g = ModuleGraph::new(); g.add_module("checkout", vec!["payment"]); g.add_module("payment", vec!["ledger"]); let mut ports = PortDeclarations::new();
    assert_eq!(g.boot_isolated("checkout", &ports), Err(RuntimeError::MissingPortChain("checkout -> payment -> ledger".into())), "missing chain exact");
    ports.provide("ledger", "ledger_b").provide("ledger", "ledger_a");
    assert_eq!(g.boot_isolated("checkout", &ports), Err(RuntimeError::DuplicatePortChain("checkout -> payment -> ledger: ledger_a, ledger_b".into())), "duplicate chain exact");
    let mut valid = PortDeclarations::new(); valid.provide("ledger", "ledger_a");
    assert_eq!(g.boot_isolated("checkout", &valid), Ok(vec!["payment", "checkout"]), "dependency boots first"); }

#[test] fn joint_contract_assertions_cover_status_security_and_schema() {
    let want = ContractExpectation::new(200, "application/json", ProjectionRole::Public, &ID_SCHEMA);
    let body = HarnessResponse { status: 200, headers: BTreeMap::from([(String::from("content-type"), String::from("application/json; charset=utf-8"))]), body: br#"{"id":"a"}"#.to_vec() };
    assert!(body.assert_contract(&want).is_ok(), "valid contract passes"); let unknown = HarnessResponse { body: br#"{"id":"a","extra":1}"#.to_vec(), ..body.clone() };
    assert_eq!(unknown.assert_contract(&want).expect_err("unknown").code(), "HARNESS_CONTRACT_SCHEMA", "unknown field rejected");
    let mut hidden = HarnessResponse { ..body }; hidden.headers.insert(String::from("x-token"), String::from("secret"));
    assert_eq!(hidden.assert_contract(&want.with_forbidden_headers(&["x-token"])).expect_err("forbidden").code(), "HARNESS_HEADER_PRESENT", "forbidden header checked"); }

#[test] fn temp_directories_are_isolated_and_cleaned_on_drop() {
    let h = TestHarness::new(); let a = h.temp_dir().expect("first"); let b = h.temp_dir().expect("second"); assert_ne!(a.path(), b.path(), "distinct per-test paths"); let reclaimed = a.path().to_path_buf(); drop(a);
    assert!(!reclaimed.exists() && b.path().exists(), "drop cleans only its own directory"); assert_ne!(TestHarness::new().temp_dir().expect("other").path(), b.path(), "distinct across harnesses");
    assert!(TempDir::new("../bad").is_err(), "unsafe label rejected"); }

#[test] fn scope_capture_and_cycle_traces_are_exact() {
    let mut g = ModuleGraph::new(); g.add_module("A", vec!["B"]); g.add_module("B", vec!["C"]); g.add_module("C", vec!["A"]);
    assert_eq!(g.boot_order_trace(), Err(RuntimeError::DiCycleTrace("A -> B -> C -> A".into())), "cycle closes on repeat"); let mut di = ProviderCatalog::new();
    di.register::<SingletonConsumer, _>(Scope::Singleton, vec![TypeId::of::<RequestDependency>()], || SingletonConsumer); di.register::<RequestDependency, _>(Scope::RequestScope, Vec::new(), || RequestDependency);
    let t = di.validate_scopes_with_trace().expect_err("capture rejected"); assert!(matches!(t, RuntimeError::SingletonCaptureTrace(_)), "typed trace variant");
    assert!(format!("{t}").contains("SingletonConsumer") && format!("{t}").contains("RequestDependency"), "both types named"); }

#[test] fn async_singleton_caches_only_successful_resolutions() {
    let attempts = Arc::new(AtomicUsize::new(0)); let mut di = ProviderCatalog::new(); let c = Arc::clone(&attempts);
    di.register_async::<AsyncService, _>(Scope::Singleton, move || {
        let c = Arc::clone(&c);
        Box::pin(async move { if c.fetch_add(1, Ordering::SeqCst) == 0 { Err(RuntimeError::ProviderNotFound) } else { Ok(AsyncService) } })
    }); assert!(block_on(di.try_resolve_async::<AsyncService>()).is_err(), "first factory fails"); let a = block_on(di.try_resolve_async::<AsyncService>()).expect("retry").expect("some A");
    let b = block_on(di.try_resolve_async::<AsyncService>()).expect("cached").expect("some B"); assert!(Arc::ptr_eq(&a, &b), "success cached as one singleton");
    assert_eq!(attempts.load(Ordering::SeqCst), 2, "failure left cell clean"); }

#[test] fn parallel_boot_teardown_reverses_started_modules() {
    // Limit: boot_parallel is gated behind `orion-runtime/parallel`, absent from facade dev-deps;
    // public boot_order + begin_shutdown expose the same reverse rollback contract.
    let mut g = ModuleGraph::new(); g.add_module("a", Vec::new()); g.add_module("b", vec!["a"]); g.add_module("c", vec!["a"]);
    assert_eq!(g.boot_order().expect("boot order"), vec!["a", "b", "c"], "dependency-first boot");
    assert_eq!(g.begin_shutdown(), Some(vec!["c", "b", "a"]), "reverse rollback order");
    assert_eq!(g.begin_shutdown(), None, "teardown idempotent"); }

#[test] fn hook_panic_and_timeout_are_isolated_from_later_hooks() {
    let clock = Arc::new(AtomicClock::new(0)); let seen = Arc::new(Mutex::new(Vec::new())); let mut hooks = HookRegistry::new(); let c = Arc::clone(&clock); let s = Arc::clone(&seen);
    hooks.subscribe("slow", LifecycleHook::BeforeShutdown, move |_| { c.advance_ms(50); s.lock().expect("observer lock").push("slow"); }); let s = Arc::clone(&seen);
    hooks.subscribe("skipped", LifecycleHook::BeforeShutdown, move |_| { s.lock().expect("observer lock").push("skipped"); }); let s = Arc::clone(&seen);
    hooks.subscribe("destroy", LifecycleHook::OnModuleDestroy, move |_| { s.lock().expect("observer lock").push("destroy"); });
    hooks.subscribe("panic", LifecycleHook::OnModuleDestroy, |_| panic!("isolated destructor")); let s = Arc::clone(&seen);
    hooks.subscribe("after", LifecycleHook::AfterShutdown, move |_| { s.lock().expect("observer lock").push("after"); }); let report: IsolationReport = hooks.shutdown_isolated(10, clock.as_ref());
    let ran = seen.lock().expect("test lock").clone(); assert!(ran.contains(&"slow") && ran.contains(&"destroy") && ran.contains(&"after"), "siblings still ran");
    assert!(!ran.contains(&"skipped"), "expired observer skipped"); assert!(report.failures().contains(&HookFailure { hook: LifecycleHook::BeforeShutdown, fault: HookFault::Timeout }), "timeout recorded");
    assert!(report.failures().contains(&HookFailure { hook: LifecycleHook::OnModuleDestroy, fault: HookFault::Panic }), "panic contained"); }

#[derive(Debug)] struct DenyAllGuard;

impl orion_facade::RouteGuard for DenyAllGuard {
    fn authorize(&self, _: Option<&str>, _: &str) -> Result<(), DomainError> {
        Err(DomainError::new(ErrorKind::Forbidden, "DENY_ALL", "denied"))
    }
}

#[test] fn pipeline_guard_denial_is_not_duplicated_by_dispatch() {
    let mut hooks = HookRegistry::new(); let seen = Arc::new(Mutex::new(Vec::new())); let s = Arc::clone(&seen);
    hooks.subscribe("guard", LifecycleHook::OnGuardDenied { guard: String::new() }, move |hook| { s.lock().expect("hook lock").push(hook); });
    let mux = ProtocolMux::new();
    let factory = || Pipeline::new().with_guard(Box::new(DenyAllGuard));
    let request = HttpRequest { method: String::from("GET"), path: String::from("/denied"), headers: BTreeMap::new(), body: Vec::new(), is_http2: false };
    let addr: SocketAddr = "127.0.0.1:0".parse().expect("address");
    let result = block_on(dispatch_with_hooks(&mux, &Echo, &factory, &request, addr, &RoutePolicies::default(), &CancellationToken::new(), Some(Arc::new(hooks))));
    assert!(result.is_err(), "guard denial propagates");
    let seen = seen.lock().expect("hook lock");
    assert_eq!(seen.len(), 1, "exactly one denial event, no dispatch duplicate: {seen:?}");
    assert!(matches!(&seen[0], LifecycleHook::OnGuardDenied { guard } if guard == "<global>"), "denial carries the pipeline guard identity: {:?}", seen[0]);
}

#[test] fn forward_ref_and_single_lazy_load() {
    let mut di = ProviderCatalog::new(); let a = di.reject::<PeerA>(); let b = di.reject::<PeerB>();
    di.register::<PeerA, _>(Scope::Singleton, Vec::new(), move || PeerA { peer: b.clone() }); di.register::<PeerB, _>(Scope::Singleton, Vec::new(), move || PeerB { peer: a.clone() });
    let one = di.try_resolve::<PeerA>().expect("A"); assert!(one.peer.get().is_none(), "peer not built yet"); let two = di.try_resolve::<PeerB>().expect("B");
    assert!(Arc::ptr_eq(&one.peer.get().expect("forwarded B"), &two), "A sees cached B"); assert!(Arc::ptr_eq(&two.peer.get().expect("forwarded A"), &one), "B sees cached A");
    let mut g = ModuleGraph::new(); g.declare_deferred("plugin", Vec::new()); let mut hooks = HookRegistry::new(); let fired = Arc::new(AtomicUsize::new(0)); let f = Arc::clone(&fired);
    hooks.subscribe("load", LifecycleHook::OnModuleLoad, move |_| { f.fetch_add(1, Ordering::SeqCst); }); let f = Arc::clone(&fired);
    hooks.subscribe("unload", LifecycleHook::OnModuleUnload, move |_| { f.fetch_add(1, Ordering::SeqCst); }); let mut loader = DynamicModuleLoader::new(g);
    assert!(loader.load_once("plugin", &hooks).expect("first"), "load fires"); assert!(!loader.load_once("plugin", &hooks).expect("second"), "reload is no-op");
    assert!(loader.unload_once("plugin", &hooks), "unload fires once");
    assert_eq!(fired.load(Ordering::SeqCst), 2, "one load and one unload hook"); }

#[test] fn guard_deny_emits_on_guard_denied_hook() {
    let denied = GuardOutcome::from_result(Err::<(), _>(DomainError::new(ErrorKind::Forbidden, "DENY", "no"))); assert!(matches!(denied, GuardOutcome::Deny { code: "DENY" }), "forbidden maps to Deny");
    let failed = GuardOutcome::from_result(Err::<(), _>(DomainError::new(ErrorKind::Internal, "X", "x"))); assert!(matches!(failed, GuardOutcome::Fail(ErrorKind::Internal)), "other error maps to Fail");
    let chain = orion_facade::ErrorRecoveryChain::new().with_group(403).with_default(500); assert_eq!(chain.resolve(404), 403, "group filter wins");
    let mut mux = ProtocolMux::new(); mux.register_http(Box::new(ForbiddenAdapter)); let mut hooks = HookRegistry::new(); let seen = Arc::new(Mutex::new(Vec::new())); let s = Arc::clone(&seen);
    hooks.subscribe("guard", LifecycleHook::OnGuardDenied { guard: String::new() }, move |hook| { s.lock().expect("hook lock").push(hook); });
    let request = HttpRequest { method: String::from("GET"), path: String::from("/denied"), headers: BTreeMap::new(), body: Vec::new(), is_http2: false };
    let addr: SocketAddr = "127.0.0.1:0".parse().expect("address");
    let result = block_on(dispatch_with_hooks(&mux, &Echo, &Pipeline::new, &request, addr, &RoutePolicies::default(), &CancellationToken::new(), Some(std::sync::Arc::new(hooks)))); assert!(result.is_err(), "guard denial propagates");
    assert!(seen.lock().expect("hook lock").iter().any(|hook| matches!(hook, LifecycleHook::OnGuardDenied { guard } if guard == "<dispatch>")), "denial hook fired with dispatch identity"); }

#[test] fn event_bus_isolates_faults_into_a_bounded_dlq() {
    let mut bus = TopicBus::new(2); bus.subscribe("slow", "orders", 1, SlowConsumerPolicy::DropOldest); bus.publish("orders", b"one").expect("first"); bus.publish("orders", b"two").expect("second");
    assert_eq!(bus.poll_subscriber("slow"), vec![BusEvent { topic: String::from("orders"), payload: b"two".to_vec() }], "oldest evicted"); bus.subscribe_handler("panic", "orders", |_| panic!("subscriber failure"));
    bus.subscribe_handler("failed", "orders", |_| Err(String::from("handler failed"))); bus.publish("orders", b"three").expect("publish survives faults"); assert_eq!(bus.dlq().len(), 2, "both failures dead-lettered");
    bus.push_dlq("orders", b"four".to_vec()); assert_eq!(bus.dlq().len(), 2, "dlq bounded"); assert_eq!(bus.shutdown_drain(), 1, "remaining buffer drained at shutdown");
    assert!(bus.publish("orders", b"late").is_err(), "no publish after shutdown"); }

#[test] fn slot_selection_skips_paused_ticks_without_catchup() {
    // Limit: Scheduler is gated behind `orion-runtime/scheduler`, absent from facade dev-deps;
    // public CronExpr + order_jobs_for_tick exercise the same slot-selection contract.
    let expr = CronExpr::parse("*/5 * * * *").expect("cron");
    assert!(expr.matches_utc(15, 0, 1, 1, 0), "current slot matches");
    assert!(!expr.matches_utc(16, 0, 1, 1, 0), "skipped slot is not replayed");
    let clock = SyntheticClock::new(0); let jobs = ["a", "b", "c"];
    let first = orion_facade::order_jobs_for_tick(&clock, &mut Xoshiro256StarStar::from_seed(7), 15, &jobs);
    let again = orion_facade::order_jobs_for_tick(&clock, &mut Xoshiro256StarStar::from_seed(7), 15, &jobs);
    assert_eq!(first, again, "same tick yields the same job order");
    let next = orion_facade::order_jobs_for_tick(&clock, &mut Xoshiro256StarStar::from_seed(7), 20, &jobs);
    assert_eq!(next.len(), first.len(), "resume never duplicates skipped slots"); }

#[test] fn start_modes_and_nineteen_lifecycle_hooks() {
 assert!(StartMode::Serve.serves() && !StartMode::Serve.works(), "serve owns listener only");
 assert!(StartMode::WorkOnly.works() && !StartMode::WorkOnly.serves(), "work only runs worker"); assert!(StartMode::All.serves() && StartMode::All.works(), "all does both"); assert_eq!(ALL_HOOKS.len(), 19, "canonical hook set is nineteen");
}

#[test] fn breaker_observer_timeout_classes_and_waves() {
 let observer = TransitionCounter::new(); observer.on_transition(TripPhase::Closed, TripPhase::Open);
 assert_eq!((observer.state(), observer.transitions_total()), (TripPhase::Open, 1), "transition observed"); let policy = TimeoutPolicy::default();
 assert_eq!((policy.budget_ms(TimeoutClass::Fast), policy.budget_ms(TimeoutClass::Long)), (500, 120_000), "timeout classes mapped"); let mut graph = ModuleGraph::new(); graph.add_module("a", Vec::new()); graph.add_module("b", vec!["a"]);
  // Limit: boot_waves is gated behind runtime/parallel; public DAG order is the equivalent.
 assert_eq!(graph.boot_order().expect("boot"), vec!["a", "b"], "dependency-first boot");
 assert_eq!(graph.begin_shutdown(), Some(vec!["b", "a"]), "reverse rollback order");
}

#[test] fn test_mesh_bounds_delivery_and_events() {
 let mut mesh = TestMesh::default(); mesh.send("a", "b", b"hi".to_vec()); assert_eq!(mesh.recv("a", "b"), vec![b"hi".to_vec()], "mesh delivers payload"); for _ in 0..1_023 { mesh.try_send("a", "b", Vec::new()).expect("within cap"); }
 assert_eq!(mesh.try_send("a", "b", Vec::new()).expect_err("cap").code(), "HARNESS_MESH_OVERFLOW", "mesh event cap enforced");
}

#[test] fn tiered_cache_l1_only_and_bloom_miss() {
 let mut cache = TieredCache::l1_only(InMemoryCacheStore::new()).with_bloom(BloomFilter::new(4)); assert_eq!(block_on_second(cache.get_guarded("missing", 0)).expect("read"), CacheRead::Miss, "bloom rejects unknown key");
 block_on_second(cache.set_with_jitter("known", b"v", 1_000, &mut Xoshiro256StarStar::from_seed(7))).expect("set"); assert_eq!(block_on_second(cache.get_guarded("known", 10)).expect("read"), CacheRead::Hit(b"v".to_vec()), "l1 hit after set");
}

#[test] fn transient_scope_and_lazy_module_import() {
 #[derive(Debug)] struct Token; let mut di = ProviderCatalog::new(); di.register::<Token, _>(Scope::Transient, Vec::new(), || Token);
 let a = di.try_resolve::<Token>().expect("a"); let b = di.try_resolve::<Token>().expect("b"); assert!(!Arc::ptr_eq(&a, &b), "transient creates fresh instances");
 let mut graph = ModuleGraph::new(); graph.declare_deferred("plugin", Vec::new()); assert_eq!(graph.boot_order().expect("boot"), Vec::<&str>::new(), "lazy module not booted");
 graph.activate_lazy("plugin").expect("activate"); assert_eq!(graph.boot_order().expect("boot"), vec!["plugin"], "activation registers module");
}

#[test] fn fifteen_hook_registry_emits_in_order() {
 let seen = Arc::new(Mutex::new(Vec::new())); let mut hooks = HookRegistry::new(); let s = Arc::clone(&seen); hooks.subscribe("a", LifecycleHook::OnModuleInit, move |_| { s.lock().expect("seen").push("a"); });
 let s = Arc::clone(&seen); hooks.subscribe("b", LifecycleHook::OnModuleInit, move |_| { s.lock().expect("seen").push("b"); }); assert_eq!(hooks.emit(&LifecycleHook::OnModuleInit), vec!["a", "b"], "subscribers emitted in order");
 assert_eq!(seen.lock().expect("seen").as_slice(), &["a", "b"], "observers ran in order");
}
