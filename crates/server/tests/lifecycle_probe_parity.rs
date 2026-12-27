//! Integration tests for provider vitals, serverless lifecycle hooks,
//! live config handle wiring, configurable health probe timeouts, and `/_version` JSON.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use orion_contracts::{
    BoxFuture, CallContext, DomainError, HealthProbe, OperationCall, OperationInvoker,
    OperationOutput, PoolHealth, PoolHealthState,
};
use orion_mux::mux::ProtocolMux;
use orion_runtime::{HookRegistry, LifecycleEvent};
use orion_server::serverless::{ServerlessApp, ServerlessRequest};
use orion_server::{Pipeline, ProviderVitals};

#[derive(Debug)]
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

#[derive(Debug)]
struct SlowProbe {
    delay_ms: u64,
}

impl HealthProbe for SlowProbe {
    fn health(&self) -> BoxFuture<'_, Result<PoolHealth, DomainError>> {
        let delay = self.delay_ms;
        Box::pin(async move {
            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
            Ok(PoolHealth { state: PoolHealthState::Healthy, utilization_pct: 5 })
        })
    }
}

#[tokio::test]
async fn provider_vitals_zero_constructs_with_errors_is_saturated() {
    let vitals = ProviderVitals::new();
    assert_eq!(
        vitals.health().await.expect("empty healthy").state,
        PoolHealthState::Healthy
    );
    vitals.record_error("pool init failed");
    let report = vitals.health().await.expect("errors-only saturated");
    assert_eq!(report.state, PoolHealthState::Saturated);
    assert_eq!(report.utilization_pct, 100);
}

#[tokio::test]
async fn serverless_app_emits_startup_and_shutdown_hooks() {
    let seen: Arc<Mutex<Vec<LifecycleEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let mut hooks = HookRegistry::new();
    for event in orion_runtime::PRE_READY_STARTUP_HOOKS
        .iter()
        .chain(orion_runtime::SHUTDOWN_HOOKS.iter())
    {
        let log = Arc::clone(&seen);
        let target = event.clone();
        hooks.subscribe_event("audit", event.clone(), move |_payload| {
            log.lock().expect("log lock").push(target.clone());
        });
    }

    let app = ServerlessApp::new(ProtocolMux::new(), Arc::new(OkInvoker), Arc::new(Pipeline::new))
        .with_hooks(Arc::new(hooks));
    let response = app.handle(ServerlessRequest::new("GET", "/_live")).await;
    assert_eq!(response.status, 200);
    app.shutdown().await;
    app.shutdown().await;

    let recorded = seen.lock().expect("log lock").clone();
    assert!(recorded.contains(&LifecycleEvent::ModuleConfigured));
    assert!(recorded.contains(&LifecycleEvent::ApplicationBooted));
    assert!(recorded.contains(&LifecycleEvent::PreShutdown));
    assert!(recorded.contains(&LifecycleEvent::ShutdownComplete));
    assert_eq!(
        recorded.iter().filter(|e| **e == LifecycleEvent::PreShutdown).count(),
        1,
        "PreShutdown fires once"
    );
    assert_eq!(
        recorded.iter().filter(|e| **e == LifecycleEvent::ShutdownComplete).count(),
        1,
        "ShutdownComplete fires once even on repeated shutdown()"
    );
}

#[test]
fn app_retains_validated_service_container() {
    use orion_runtime::ProviderCatalog;
    use orion_server::{AppBuilder, BindAddress, StartMode};

    #[derive(Debug)]
    struct ConfigSeed(u32);

    let mut catalog = ProviderCatalog::new();
    catalog.register_eager::<ConfigSeed, _>(Vec::new(), || ConfigSeed(9)).expect("register");
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(std::net::SocketAddr::from(([127, 0, 0, 1], 0))))
        .with_invoker(Arc::new(OkInvoker))
        .with_service_container(catalog)
        .build()
        .expect("app builds");
    let container = app.service_container().expect("container retained on App");
    let mut guard = container.lock().expect("lock");
    assert_eq!(guard.resolve_strict::<ConfigSeed>().expect("resolved").0, 9);
}

#[cfg(all(feature = "resilience", feature = "toml-config"))]
#[tokio::test]
async fn config_handle_wires_flag_gate_and_live_admin_config() {
    use orion_runtime::LiveConfig;
    use orion_server::{AppBuilder, BindAddress, FlagGateGuard, StartMode, parse_operational_config};

    let initial = parse_operational_config("max_connections = 16\ndisabled_features = [\"beta\"]\n")
        .expect("initial config");
    let live = Arc::new(LiveConfig::new(initial.clone()));
    let gate = Arc::new(FlagGateGuard::new(initial));
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(std::net::SocketAddr::from(([127, 0, 0, 1], 0))))
        .with_invoker(Arc::new(OkInvoker))
        .with_config_handle(Arc::clone(&live), Arc::clone(&gate))
        .build()
        .expect("app builds");
    let serverless = app.to_serverless().expect("serverless");
    // Disabled feature is enforced through the pipeline wired by with_config_handle.
    assert!(!gate.is_enabled("beta"));
    let updated = parse_operational_config("max_connections = 48\ndisabled_features = []\n")
        .expect("updated config");
    gate.reload(updated).expect("reloads live");
    assert!(gate.is_enabled("beta"));
    let live_resp = serverless.handle(ServerlessRequest::new("GET", "/_live")).await;
    assert_eq!(live_resp.status, 200);
}

#[cfg(feature = "resilience")]
#[tokio::test]
async fn health_probe_timeout_is_configurable_on_served_paths() {
    use orion_server::{AppBuilder, BindAddress, StartMode};

    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(std::net::SocketAddr::from(([127, 0, 0, 1], 0))))
        .with_invoker(Arc::new(OkInvoker))
        .with_health_probe("slow_db", Arc::new(SlowProbe { delay_ms: 120 }))
        .with_health_probe_timeout_ms(20)
        .build()
        .expect("app builds");
    let serverless = app.to_serverless().expect("serverless");
    let resp = serverless.handle(ServerlessRequest::new("GET", "/_ready")).await;
    assert_eq!(resp.status, 503, "20ms timeout must fail 120ms indicator");
    assert!(
        String::from_utf8_lossy(&resp.body).contains("slow_db=unavailable"),
        "body reports timed out indicator"
    );
}
