//! Admission control, rate limiting, circuit breaking, retries, and overload resilience through public facade APIs.

use std::collections::BTreeMap;
use orion_contracts::test_util::Xoshiro256StarStar;
use orion_contracts::{CancellationToken, BoxFuture, CallContext, CorrelationId, DomainError, ErrorKind, HealthProbe, OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope, PoolHealthState, PageRequest as ContractPage};
use orion_mux::ProbeState; use orion_server::{Pipeline, PipelineRequest, ProviderVitals, readiness_report, H3_MAX_PAYLOAD_BYTES, SSE_MAX_PAYLOAD_BYTES, ServerTimeouts, TransportFamily, TransportProfile, UDP_MAX_PAYLOAD_BYTES, AuthHook, ConnectionAdmission};
use orion_resilience::{TripPhase, CallOutcome, TripGate, Bulkhead, IdempotencyGuard, ReconnectStateMachine, FailurePolicy, RateLimiter, ResilienceError, decide, LoadShedder, RateLimitDimension, RetryPolicy, BatchExecutor, DeadlineWheel, BandwidthQuota, IdempotencyKey, StreamBackpressure, StreamMemoryBudget};
use orion_runtime::SingleFlight;
use std::future::Future;
use orion_transport_rest::{CachePolicy, HttpMethod, HttpPipeline, HttpRequest, PipelinePolicy, RedirectPolicy, RestError, apply_rate_limit};
use orion_server::http_probe::probe_state_from_status;
use orion_transport_rest::server::{AdmissionPressure, ReadDeadlineOutcome, ReadPhase};

#[derive(Debug)] struct Echo;

impl OperationInvoker for Echo { fn invoke<'a>(&'a self, _: &'a CallContext, call: OperationCall) -> BoxFuture<'a, Result<OperationOutput, DomainError>> { Box::pin(async move { Ok(OperationOutput { status: 200, payload: call.payload, metadata: BTreeMap::new() }) }) } }

fn run<F: Future<Output = ()>>(f: F) { tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime").block_on(f) }

fn ctx() -> CallContext { CallContext::new(TenantScope::Global, CorrelationId::default(), CancellationToken::new(), ReadConsistency::Primary, ProjectionRole::Authenticated) }

fn req(method: HttpMethod, path: &str, headers: &[(String, String)]) -> HttpRequest { HttpRequest::new(method, path, "", headers, b"", 0) }

#[derive(Debug)] struct EchoSecond;

impl OperationInvoker for EchoSecond { fn invoke<'a>(&'a self, _: &'a CallContext, c: OperationCall) -> BoxFuture<'a, Result<OperationOutput, DomainError>> { Box::pin(async move { Ok(OperationOutput { status: 200, payload: c.payload, metadata: BTreeMap::new() }) }) } }

fn call(op: &str, body: &[u8]) -> OperationCall { OperationCall { operation: String::from(op), payload: body.to_vec(), metadata: BTreeMap::new() } }

fn block_on<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime").block_on(future)
}

#[test]
fn reconnect_backoff_budget_and_breaker() {
    let mut machine = ReconnectStateMachine::new(100, 1_000, 3);
    assert_eq!(machine.next_delay_ms(), Some(100), "first delay"); assert_eq!(machine.next_delay_ms(), Some(200), "second delay");
    assert_eq!(machine.next_delay_ms(), Some(400), "third delay"); assert_eq!(machine.next_delay_ms(), None, "budget spent");
    machine.reset(); assert!(machine.has_budget(), "reset restores budget"); machine.note_breaker_open(); assert!(!machine.has_budget(), "breaker suspends reconnect");
    let mut breaker = TripGate::new(2, 500); breaker.record_outcome(CallOutcome::ClientError, 0, None);
    assert_eq!(breaker.state(), TripPhase::Closed, "client error never trips");
    breaker.record_outcome(CallOutcome::ServerFailure, 10, None); breaker.record_outcome(CallOutcome::ServerFailure, 20, None);
    assert_eq!(breaker.state(), TripPhase::Open, "threshold trips"); assert!(breaker.allow(30, None).is_err(), "open rejects calls");
    assert!(breaker.allow(520, None).is_ok(), "cooldown allows probe");
}

#[test]
fn single_flight_and_shared_guard_defenses() {
    let gate = SingleFlight::new(); assert!(gate.try_acquire("orders:1")); assert!(!gate.try_acquire("orders:1")); assert_eq!(gate.in_flight_count(), 1); gate.release("orders:1"); assert!(gate.try_acquire("orders:1")); gate.release("orders:1");
    run(async { let bundle = orion_server::shared::SharedGuards::new().with_pre_rate_limiter(RateLimiter::new(1, 60_000)); let c = ctx(); let op = OperationCall { operation: String::from("cache.load"), payload: Vec::new(), metadata: BTreeMap::new() };
        let mut first = Pipeline::new().with_shared_bundle(&bundle); first.invoke(PipelineRequest::new(&c, &op, &Echo, &BTreeMap::new(), "GET", "/hot")).await.expect("permit");
        let mut second = Pipeline::new().with_shared_bundle(&bundle); assert_eq!(second.invoke(PipelineRequest::new(&c, &op, &Echo, &BTreeMap::new(), "GET", "/hot")).await.expect("terminal 429 output").status, 429); });
}

#[test]
fn rate_limit_dimensions_are_isolated() {
    assert_eq!(RateLimitDimension::Ip.scoped_key("1.2.3.4"), "ip:1.2.3.4");
    let mut limiter = RateLimiter::new(1, 1_000);
    let (a, b) = (RateLimitDimension::ApiKey.scoped_key("sk-1"), RateLimitDimension::ApiKey.scoped_key("sk-2"));
    assert!(limiter.check_and_consume(&a, 0).is_ok()); assert!(limiter.check_and_consume(&a, 1).is_err());
    assert!(limiter.check_and_consume(&b, 1).is_ok()); }

#[test]
fn read_phase_timeouts_return_408_or_503() {
    let guard = ServerTimeouts::default().read_phase_timeout();
    assert_eq!(guard.ceiling_ms(ReadPhase::Header), 5_000); assert_eq!(guard.ceiling_ms(ReadPhase::Body), 30_000);
    assert_eq!(guard.evaluate(ReadPhase::Header, 5_000, AdmissionPressure::Available), ReadDeadlineOutcome::AbortRequestTimeout);
    assert_eq!(guard.abort_error(ReadPhase::Header, 5_000, AdmissionPressure::Available).map(|e| e.status_code()), Some(408));
    assert_eq!(guard.abort_error(ReadPhase::Body, 30_000, AdmissionPressure::Saturated).map(|e| e.status_code()), Some(503)); }

#[test]
fn breaker_ignores_client_errors_and_half_opens() {
    let mut breaker = TripGate::new(2, 1_000);
    for t in [10_u64, 20] { breaker.allow(t, None).expect("closed"); breaker.record_outcome(CallOutcome::ClientError, t, None); }
    assert_eq!(breaker.state(), TripPhase::Closed);
    breaker.record_outcome(CallOutcome::ServerFailure, 30, None); breaker.record_outcome(CallOutcome::ServerFailure, 40, None);
    assert_eq!(decide(breaker.state(), FailurePolicy::FailClosed), Err(ResilienceError::GateLatched));
    breaker.allow(1_100, None).expect("probe"); assert_eq!(breaker.state(), TripPhase::ProbingTrip); }

#[test]
fn shedder_and_retry_after_header() {
    let shedder = LoadShedder::new(2);
    assert!(shedder.admit(1).is_ok()); assert_eq!(shedder.admit(2), Err(ResilienceError::BulkheadFull));
    let mut pipeline = HttpPipeline::new(PipelinePolicy::new().with_rate_limit(1, 60_000).with_posture(RedirectPolicy::None, CachePolicy::NoStore));
    pipeline.add_route("GET", "/orders", b"ok".to_vec());
    let host = (String::from("host"), String::from("a.example.test"));
    assert_eq!(pipeline.handle(&req(HttpMethod::Get, "/orders", std::slice::from_ref(&host))).status(), 200);
    let denied = pipeline.handle(&req(HttpMethod::Get, "/orders", &[host]));
    assert_eq!(denied.status(), 429); assert_eq!(denied.header("Retry-After"), Some("60")); }

#[test]
fn idempotency_replay_and_conflict() {
    let mut guard = IdempotencyGuard::new(5_000);
    assert_eq!(guard.acquire("req-1", [0xaa_u8; 32], 100).expect("first"), None);
    assert_eq!(guard.acquire("req-1", [0xaa_u8; 32], 200), Err(ResilienceError::IdempotencyInFlight));
    assert_eq!(guard.acquire("req-1", [0xbb_u8; 32], 200), Err(ResilienceError::IdempotencyConflict));
    guard.complete("req-1", [0xaa_u8; 32], b"ok".to_vec(), 250);
    assert_eq!(guard.acquire("req-1", [0xaa_u8; 32], 300).expect("replay"), Some(b"ok".to_vec())); }

#[test]
fn retry_jitter_stays_inside_the_band() {
    let retry = RetryPolicy::new(3, 100, 350);
    assert_eq!((retry.delay_for_attempt(0), retry.delay_for_attempt(1), retry.delay_for_attempt(2), retry.delay_for_attempt(3)), (Some(100), Some(200), Some(350), None));
    let mut rng = Xoshiro256StarStar::from_seed(0x1100_0001);
    for _ in 0..32 { let mut machine = orion_resilience::ReconnectStateMachine::new(1_000, 60_000, 3);
        let d = machine.next_delay_with_jitter_ms(&mut rng).expect("jitter"); assert!((750..=1_250).contains(&d), "jitter {d}"); } }

#[test]
fn transport_profiles_keep_one_quota_shape() {
    assert_eq!((SSE_MAX_PAYLOAD_BYTES, H3_MAX_PAYLOAD_BYTES, UDP_MAX_PAYLOAD_BYTES), (1_048_576, 4_194_304, 65_536));
    for family in [TransportFamily::Rest, TransportFamily::Wss, TransportFamily::Grpc, TransportFamily::Sse, TransportFamily::H3, TransportFamily::Udp] {
        assert_eq!(TransportProfile::for_family(family).uniform_quota().max_response_bytes(), family.max_payload_bytes()); } }

#[test]
fn negative_lookup_is_single_flight() {
    use orion_runtime::cache::{CacheRead, InMemoryCacheStore, TieredCache};
    run(async {
        let mut cache = TieredCache::l1_only(InMemoryCacheStore::default());
        assert_eq!(cache.get_guarded("absent", 0).await.expect("cold"), CacheRead::Miss, "cold miss");
        cache.set_negative("absent").await.expect("negative");
        assert_eq!(cache.get_guarded("absent", 0).await.expect("neg hit"), CacheRead::NegativeHit, "negative sentinel blocks backend");
    });
}

#[test]
fn failed_requests_refund_the_rate_quota() {
    struct Failer;
    impl OperationInvoker for Failer { fn invoke<'a>(&'a self, _: &'a CallContext, _: OperationCall) -> BoxFuture<'a, Result<OperationOutput, DomainError>> { Box::pin(async { Err(DomainError::new(ErrorKind::Internal, "INVOKER_FAILURE", "boom")) }) } }
    run(async {
        let mut p = Pipeline::new().with_pre_rate_limit(RateLimiter::new(1, 60_000));
        let c = ctx(); let operation = call("orders.create", b"{}"); let headers = BTreeMap::new();
        for _ in 0..3 { let req = PipelineRequest::new(&c, &operation, &Failer, &headers, "POST", "/o"); assert_eq!(p.invoke(req).await.unwrap_err().code(), "INVOKER_FAILURE"); }
    });
}

#[test]
fn rate_limit_dimensions_are_isolated_per_identity() {
    use orion_resilience::quota::{QuotaCeilingResolver, PerRoleLimits, RateLimiter};
    #[derive(Debug)] struct SubjectHook;
    impl AuthHook for SubjectHook {
        fn authenticate(&self, headers: &BTreeMap<String, String>) -> Result<Option<String>, DomainError> { Ok(headers.get("x-subject").cloned()) }
    }
    let rules = PerRoleLimits::new().with_role("identity:svc-", 3).with_role("identity:", 1);
    let mut direct = RateLimiter::new(2, 60_000).with_role_limits(rules).with_ceiling_resolver(QuotaCeilingResolver::new(|key| if key == "apikey:vip" { 9 } else { 1 }));
    assert_eq!(direct.effective_limit("identity:svc-a"), 3, "role rule wins over the base limit");
    assert_eq!(direct.effective_limit("identity:user"), 1, "fallback role limit wins over the base");
    assert_eq!(direct.effective_limit("apikey:vip"), 9, "dynamic cap wins over the base");
    assert_eq!(direct.effective_limit("apikey:other"), 1, "dynamic cap applies to non-vip api keys");
    assert_eq!(direct.remaining_post_auth("identity:svc-a", 0), 3, "remaining uses the effective limit");
    assert_eq!(direct.check_post_auth("identity:svc-a", 0), Ok(2), "first matching role wins"); assert_eq!(direct.check_post_auth("identity:svc-a", 0), Ok(1), "first rule decrements"); assert_eq!(direct.check_post_auth("identity:svc-a", 0), Ok(0), "first rule cap consumed");
    assert!(direct.check_post_auth("identity:svc-a", 0).is_err(), "first rule cap enforced"); assert_eq!(direct.check_post_auth("identity:user", 0), Ok(0), "fallback role limit applies"); assert_eq!(direct.check_post_auth("apikey:vip", 0), Ok(8), "dynamic cap applies");
    run(async {
        let mut p = Pipeline::new().with_auth(Box::new(SubjectHook)).with_post_rate_limit(RateLimiter::new(1, 60_000).with_role_limits(PerRoleLimits::new().with_role("identity:svc-", 1)));
        let auth = BTreeMap::from([(String::from("x-subject"), String::from("svc-a"))]);
        p.invoke(PipelineRequest::new(&ctx(), &call("op", b""), &EchoSecond, &auth, "POST", "/o")).await.expect("first authenticated call");
        let limited = p.invoke(PipelineRequest::new(&ctx(), &call("op", b""), &EchoSecond, &auth, "POST", "/o")).await.expect("limited outcome is a 429 output");
        assert_eq!(limited.status, 429, "authenticated subject consumes the post-auth quota");
        assert!(limited.metadata.get("Retry-After").is_some_and(|value| value.parse::<u64>().is_ok_and(|seconds| seconds >= 1)), "post-auth rejection carries a retry wait: {:?}", limited.metadata);
        assert_eq!(limited.metadata.get("RateLimit-Limit").map(String::as_str), Some("1"), "post-auth rejection carries the effective limit");
        let anon = BTreeMap::new();
        for _ in 0..3 { p.invoke(PipelineRequest::new(&ctx(), &call("op", b""), &EchoSecond, &anon, "POST", "/o")).await.expect("anonymous route skips post-auth quota"); }
    });
}

#[test]
fn timer_wheel_delivers_same_tick_tasks_without_aliasing() {
    let mut w = DeadlineWheel::new(); assert!(w.schedule(10, "cleanup-a")); assert!(w.schedule(10, "cleanup-b"));
    let mut due = w.due(10); due.sort(); assert_eq!(due, vec!["cleanup-a", "cleanup-b"]); assert_eq!(w.due(10), Vec::<String>::new(), "due queue drained");
}

#[test]
fn batch_executor_drains_by_capacity_and_final_interval() {
    let b = BatchExecutor::try_new(4).expect("size");
    assert_eq!(b.chunk_len(10), 4); assert_eq!(b.chunk_len(2), 2); assert_eq!(b.chunk_len(0), 0);
    assert_eq!(BatchExecutor::try_new(0), Err(ResilienceError::InvalidBatchSize));
}

#[test] fn provider_vitals_drives_readiness_503() {
    let h = ProviderVitals::new(); h.record_construct(); h.record_construct(); h.record_error("db down"); assert_eq!((h.successful_builds(), h.recorded_failures()), (2, 1), "counters observed");
    assert_eq!(h.latest_failure_reason().as_deref(), Some("db down"), "last reason retained"); let (status, body) = block_on(readiness_report(&[("db", &h)], 50)); assert_eq!(status, 503, "failed provider fails readiness");
    assert_eq!(probe_state_from_status(status), ProbeState::Draining, "admin probe drains");
    assert!(body.contains("db="), "report names provider"); }

#[test] fn connection_admission_enforces_independent_limits() {
    let a = ConnectionAdmission::new(1, 2); let socket = a.accept().expect("first socket"); assert!(a.accept().is_err(), "second socket rejected"); assert_eq!(a.rejected_accepts(), 1, "rejection counted"); assert_eq!(a.active_connections(), 1, "socket counted");
    let one = a.start_request().expect("first request"); let two = a.start_request().expect("second request"); assert!(a.start_request().is_err(), "third stream rejected");
    assert_eq!(a.active_requests(), 2, "requests counted separately"); drop(socket); drop(one); drop(two);
    assert_eq!((a.active_connections(), a.active_requests()), (0, 0), "guards release on drop"); }

#[test] fn page_rate_and_health_properties_hold_under_synthetic_time() {
    let p = ContractPage::new(10, 5, 5).expect("bounded page"); assert_eq!((p.offset(), p.limit()), (10, 5), "limit bounded"); let mut limiter = RateLimiter::new(2, 1_000);
    assert_eq!(limiter.check_and_consume("key", 0).expect("first"), 1, "one permit left");
    assert_eq!(limiter.check_and_consume("key", 10).expect("second"), 0, "budget consumed");
    assert!(limiter.check_and_consume("key", 20).is_err(), "third request rejected");
    assert_eq!(limiter.check_and_consume("key", 1_000).expect("reset"), 1, "window resets");
    let healthy = ProviderVitals::new(); healthy.record_construct(); assert_eq!(block_on(healthy.health()).expect("health").state, PoolHealthState::Healthy, "starts healthy");
    assert_eq!(block_on(readiness_report(&[("db", &healthy)], 20)).0, 200, "healthy yields 200"); }

#[test] fn bulkhead_permit_is_raii_bounded() {
 let bulk = Bulkhead::new(1); let permit = bulk.try_acquire().expect("first"); assert_eq!(bulk.active(), 1, "permit counted");
 assert!(bulk.try_acquire().is_err(), "second permit refused"); drop(permit); assert_eq!(bulk.active(), 0, "permit released on drop");
}

#[test] fn brute_force_protector_backs_off_and_recovers() {
 let mut p = orion_resilience::BruteForceProtector::new(2, 100); p.record_failure("login", "alice", 0); assert!(p.check("login", "alice", 1).is_ok(), "below threshold allowed"); p.record_failure("login", "alice", 2);
 assert!(p.check("login", "alice", 50).is_err(), "locked after threshold"); p.record_success("login", "alice"); assert!(p.check("login", "alice", 50).is_ok(), "success clears history");
}

#[test] fn idempotency_lease_completion_and_conflict() {
 let mut guard = IdempotencyGuard::new(1_000); let key = IdempotencyKey::new("POST", "/orders", "t1", "u1", [1_u8; 32]);
 assert!(guard.acquire_key(&key, [1_u8; 32], 0).expect("first").is_none(), "lease acquired"); assert!(guard.acquire_key(&key, [1_u8; 32], 1).is_err(), "in-flight rejected"); guard.complete(&key.canonical(), [1_u8; 32], b"done".to_vec(), 2);
 assert_eq!(guard.acquire_key(&key, [1_u8; 32], 3).expect("replay").as_deref(), Some(&b"done"[..]), "completed response replayed"); assert!(guard.acquire_key(&key, [2_u8; 32], 4).is_err(), "fingerprint conflict");
}

#[test] fn rate_limit_dimensions_build_scoped_keys() {
 let cases = [(RateLimitDimension::Global, "global"), (RateLimitDimension::Ip, "ip:1.2.3.4"), (RateLimitDimension::Identity, "identity:u1"), (RateLimitDimension::ApiKey, "apikey:k1"), (RateLimitDimension::Role, "role:admin"), (RateLimitDimension::Tenant, "tenant:t1"), (RateLimitDimension::Endpoint, "endpoint:/x")];
 let values = ["", "1.2.3.4", "u1", "k1", "admin", "t1", "/x"]; for (idx, (dim, expected)) in cases.into_iter().enumerate() { assert_eq!(dim.scoped_key(values[idx]), expected, "dimension prefix {idx}"); }
}

#[test] fn bandwidth_quota_and_stream_backpressure() {
 let mut q = BandwidthQuota::new(4); q.try_consume(3, 0).expect("first"); assert!(q.try_consume(2, 1).is_err(), "per-second cap enforced");
 q.try_consume(2, 1_000).expect("window reset"); let mut budget = StreamMemoryBudget::new(4); budget.try_reserve(4).expect("reserve");
 assert!(StreamBackpressure::Defer.apply(&mut budget, 1).is_err(), "defer refuses overflow"); assert_eq!(budget.in_use(), 4, "defer leaves budget intact");
 budget.release(4); StreamBackpressure::ReleaseOldest.apply(&mut budget, 3).expect("release oldest"); assert_eq!(budget.in_use(), 3, "oldest reservation released");
}

#[test] fn write_chunk_timeout_and_bulkhead_isolation() {
 let timeout = orion_transport_rest::WriteChunkTimeout::new(10); assert!(timeout.should_abort(10), "chunk deadline exact");
 assert!(!timeout.should_abort(9) && !orion_transport_rest::WriteChunkTimeout::new(0).should_abort(u64::MAX), "zero disables");
 let bulk = Bulkhead::new(1); let permit = bulk.try_acquire().expect("slot"); assert!(bulk.try_acquire().is_err(), "bulkhead full"); drop(permit);
}

#[test] fn rate_limit_and_retry_after_response() {
 let mut limiter = RateLimiter::new(1, 1_000); assert_eq!(apply_rate_limit(&mut limiter, "u1", 0).expect("first"), 0, "single permit consumed");
 assert_eq!(apply_rate_limit(&mut limiter, "u1", 1).expect_err("second"), RestError::RateLimited, "429 surfaced"); assert_eq!(RestError::RateLimited.status_code(), 429, "rate limit status");
 // Exercises the linked public surface.
}
