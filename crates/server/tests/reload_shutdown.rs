//! Hot reload, readiness probes, feature gates, and graceful shutdown coordination.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use orion_contracts::{BoxFuture, CancellationToken, DomainError, ErrorKind, HealthProbe, PoolHealth};
use orion_harness::{TestHarness, HarnessResponse}; use orion_mux::{ProbeScope, ProbeState, ProtocolMux}; use orion_server::{ProviderVitals, readiness_report, AppBuilder, FlagGateGuard, ReloadOutcome, StartMode, parse_operational_config, RouteGuard, Reloadable, invalid_reload, OperationalConfig, ReloadSignal};
use orion_runtime::LifecycleEvent;
use orion_server::http_probe::probe_state_from_status;
use orion_server::reload::{ShutdownCoordinator, ShutdownSignalSource, drive_shutdown_idempotent, handle_shutdown_signal};

fn run<F: Future<Output = ()>>(f: F) { tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime").block_on(f) }

fn block_on<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime").block_on(future)
}

struct SignalBurst(Vec<Option<ReloadSignal>>);

impl ShutdownSignalSource for SignalBurst {
    fn recv_shutdown_signal(&mut self) -> BoxFuture<'_, Option<ReloadSignal>> {
        let next = self.0.remove(0); Box::pin(async move { next })
    } }

#[derive(Debug)] struct Hanging;

impl HealthProbe for Hanging {
    fn health(&self) -> BoxFuture<'_, Result<orion_contracts::PoolHealth, DomainError>> { Box::pin(async { std::future::pending().await }) } }

#[test]
fn parallel_readiness_reports_503_on_failure() {
    struct Down; impl HealthProbe for Down { fn health(&self) -> BoxFuture<'_, Result<PoolHealth, DomainError>> { Box::pin(async { Err(DomainError::new(ErrorKind::Unavailable, "DB", "down")) }) } }
    let healthy = ProviderVitals::new(); run(async { assert_eq!(readiness_report(&[("pool", &healthy)], 50).await, (200, String::from("pool=healthy"))); assert_eq!(readiness_report(&[("pool", &healthy), ("db", &Down)], 50).await, (503, String::from("pool=healthy,db=unavailable"))); });
}

#[test]
fn admin_and_public_probe_scopes() {
    assert_eq!(ProtocolMux::handle_admin_probe_private("/_version", ProbeState::Ready, ProbeScope::Admin), None, "no version metadata injected by default");
    let configured = orion_mux::mux::ProbeConfig::new().with_version_metadata("9.9.9-test");
    assert_eq!(ProtocolMux::handle_admin_probe_configured("/_version", ProbeState::Ready, ProbeScope::Admin, &configured), Some((200, "9.9.9-test")), "injected version metadata visible on admin listener");
    assert_eq!(ProtocolMux::handle_admin_probe_private("/_version", ProbeState::Ready, ProbeScope::Public), None);
    assert_eq!(ProtocolMux::handle_admin_probe("/_ready", ProbeState::Draining), Some((503, "draining")));
    let app = AppBuilder::new().with_mode(StartMode::Embedded).build().expect("embedded"); assert!(app.bind().is_none()); }

#[test]
fn public_ping_and_readiness_routes() {
    assert_eq!(ProtocolMux::handle_admin_probe("/_ping", ProbeState::Draining), Some((200, "pong")));
    assert_eq!(ProtocolMux::handle_admin_probe("/_live", ProbeState::Draining), Some((200, "ok")));
    assert_eq!(probe_state_from_status(200), ProbeState::Ready); assert_eq!(probe_state_from_status(207), ProbeState::Degraded);
    assert_eq!(probe_state_from_status(503), ProbeState::Draining);
    assert_eq!(ProtocolMux::handle_admin_probe("/_readiness", ProbeState::Draining), Some((503, "draining")));
    assert_eq!(ProtocolMux::handle_admin_probe("/_readiness", ProbeState::Ready), Some((200, "ready"))); }

#[test]
fn hot_reload_swaps_flag_gate_atomically() {
    let disabled = parse_operational_config("max_connections = 4\nmax_concurrent_requests = 2\nrate_limit_per_minute = 60\ndisabled_features = [\"beta\"]\ncors_origins = []\n").expect("disabled");
    let enabled = parse_operational_config("max_connections = 4\nmax_concurrent_requests = 2\nrate_limit_per_minute = 60\ndisabled_features = []\ncors_origins = []\n").expect("enabled");
    let gate = FlagGateGuard::new(disabled); assert!(!gate.is_enabled("beta"));
    assert_eq!(gate.reload(enabled).expect("reload"), ReloadOutcome::Applied); assert!(gate.is_enabled("beta")); }

#[test]
fn stale_snapshot_survives_a_rejected_reload() {
    let v = Reloadable::new(String::from("last-known-good"), 0);
    assert!(v.apply_at(1, |_| Err(invalid_reload())).is_err());
    v.with(|cur| assert_eq!(cur, "last-known-good"));
}

#[test]
fn probe_states_separate_startup_live_and_ready() {
    assert_eq!(ProtocolMux::handle_admin_probe("/_ready", ProbeState::Draining), Some((503, "draining")));
    assert_eq!(ProtocolMux::handle_admin_probe("/_ready", ProbeState::Ready), Some((200, "ready")));
    let app = AppBuilder::new().with_mode(StartMode::Embedded).build().expect("embedded");
    assert_eq!(app.mode(), StartMode::Embedded); assert!(app.bind().is_none());
}

#[test] fn harness_barrier_and_post_shutdown_rejection() {
    block_on(async {
        let mut h = TestHarness::new(); h.spawn_tracked(async {});
        let v = TestHarness::run_with_barrier_checked(3, |i| async move { i * 2 }).await;
        assert_eq!(v, vec![Ok(0), Ok(2), Ok(4)], "checked barrier keeps every result");
        h.shutdown_handle().store(true, Ordering::Release);
        let e = h.request_rest("GET", "/x", b"", |_, _, _| HarnessResponse { status: 200, headers: BTreeMap::new(), body: Vec::new() }).expect_err("shutdown rejects dispatch");
        assert_eq!(e.code(), "HARNESS_SHUT_DOWN", "ensure_active is observable");
        assert_eq!(h.drain(10).await.expect("clean drain"), 1, "tracked task joined");
    }); }

#[test] fn duplicate_signals_emit_pre_shutdown_once_and_flip_readiness() {
    let token = CancellationToken::new(); let emitted = Arc::new(AtomicUsize::new(0)); let c = Arc::clone(&emitted);
    let coordinator = ShutdownCoordinator::new(token.clone()).with_observer(move |h| { assert_eq!(h, LifecycleEvent::PreShutdown, "only pre-shutdown emitted"); c.fetch_add(1, Ordering::SeqCst); });
    let mut source = SignalBurst(vec![Some(ReloadSignal::Terminate), Some(ReloadSignal::Interrupt), None]); block_on(drive_shutdown_idempotent(&mut source, &coordinator));
    assert_eq!(emitted.load(Ordering::SeqCst), 1, "duplicate signals coalesced"); assert!(coordinator.before_emitted() && token.is_cancelled(), "drain requested once");
    assert_eq!(ProtocolMux::handle_admin_probe("/_ready", coordinator.ready_state()), Some((503, "draining")), "readiness flips before drain");
    assert!(!handle_shutdown_signal(ReloadSignal::Hangup, &coordinator), "hangup is not shutdown"); }

#[test] fn reload_coalesces_bursts_and_preserves_last_good() {
    let v = Reloadable::new(10_u32, 100); assert_eq!(v.apply_at(1_000, |_| Ok(20)).expect("apply"), ReloadOutcome::Applied, "first applies");
    assert_eq!(v.apply_at(1_050, |_| Ok(30)).expect("coalesced"), ReloadOutcome::Coalesced, "burst coalesced"); assert_eq!(v.get(), 20, "last good retained");
    assert!(v.apply_at(1_200, |_| Err(orion_server::invalid_reload())).is_err(), "corrupt rejected"); assert_eq!(v.get(), 20, "invalid never publishes");
    assert_eq!(v.apply_at(1_300, |c| Ok(c + 5)).expect("later"), ReloadOutcome::Applied, "later applies");
    assert_eq!(v.get(), 25, "valid successor published"); }

#[test] fn hanging_indicator_times_out_to_503_without_blocking_peers() {
    let healthy = ProviderVitals::new(); healthy.record_construct(); let (status, body) = block_on(readiness_report(&[("ok", &healthy), ("hung", &Hanging)], 10)); assert_eq!(status, 503, "slow probe fails closed");
    assert!(body.contains("hung=unavailable"), "timed-out provider named"); assert!(body.contains("ok=healthy"), "peer probe still reported");
    assert_eq!(block_on(readiness_report(&[("ok", &healthy)], 10)).0, 200, "healthy-only stays 200"); }

#[test] fn flag_gate_switches_protected_routes_at_runtime() {
    let gate = orion_server::FlagGateGuard::new(OperationalConfig::default()); assert!(gate.is_enabled("beta"), "feature starts enabled");
    let disabled = OperationalConfig::default().with_disabled_features(vec![String::from("beta")]); assert_eq!(gate.reload(disabled).expect("reload"), ReloadOutcome::Applied, "candidate accepted");
    assert!(!gate.is_enabled("beta"), "live flag flipped"); assert_eq!(gate.authorize(None, "beta").expect_err("denied").code(), "FEATURE_DISABLED", "guard denies route");
    assert!(gate.authorize(None, "stable").is_ok(), "other routes unaffected"); }
