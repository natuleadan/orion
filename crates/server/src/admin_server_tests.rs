use std::io::{Read as _, Write as _};
use std::net::TcpStream;

/// Binds the admin listener inside its own runtime and returns its address.
///
/// Binding first (instead of probing a port, dropping it, and rebinding
/// in the server thread) removes the ephemeral-port race against other
/// parallel tests.
fn spawn_admin_runtime(
    runtime: super::AdminRuntimeConfig,
) -> (std::net::SocketAddr, orion_contracts::CancellationToken, std::thread::JoinHandle<Result<(), orion_contracts::DomainError>>) {
    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    let cancellation = orion_contracts::CancellationToken::new();
    let token = cancellation.clone();
    let server = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind listener");
            let addr = listener.local_addr().expect("listener addr");
            let _ = addr_tx.send(addr);
            super::serve_admin_runtime_with_listener(listener, token, runtime).await
        })
    });
    (addr_rx.recv().expect("listener addr channel"), cancellation, server)
}

#[test]
fn stalled_admin_client_does_not_block_concurrent_metrics_scrape() {
    let (addr, cancellation, server) = spawn_admin_runtime(super::AdminRuntimeConfig::default());
    let mut stalled = TcpStream::connect(addr).expect("connect stalled client");
    stalled
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n")
        .expect("partial head");

    let mut fast = TcpStream::connect(addr).expect("connect fast client");
    fast.set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .expect("timeout");
    fast.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .expect("write");
    let mut out = Vec::new();
    fast.read_to_end(&mut out)
        .expect("fast scrape finishes without waiting on stalled client");
    assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 200"));
    drop(stalled);
    cancellation.cancel();
    assert!(server.join().expect("join").is_ok());
}

#[test]
fn version_probe_negotiates_json_and_plain_text_content_type() {
    for (payload, expected_ct) in [
        ("0.2.0", "content-type: text/plain; charset=utf-8"),
        ("{\"version\":\"0.2.0\"}", "content-type: application/json; charset=utf-8"),
    ] {
        let config = orion_mux::mux::ProbeConfig::default().with_version_json(payload);
        let (addr, cancellation, server) = spawn_admin_runtime(super::AdminRuntimeConfig {
            probe_config: Some(config),
            ..super::AdminRuntimeConfig::default()
        });
        let mut client = TcpStream::connect(addr).expect("connect client");
        client.write_all(b"GET /_version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").expect("write");
        let mut out = Vec::new();
        client.read_to_end(&mut out).expect("read");
        let text = String::from_utf8_lossy(&out);
        assert!(text.starts_with("HTTP/1.1 200"), "200 ok: {text}");
        assert!(text.to_ascii_lowercase().contains(expected_ct), "expected {expected_ct} in {text}");
        cancellation.cancel();
        assert!(server.join().expect("join").is_ok());
    }
}

#[cfg(feature = "profiling")]
#[test]
fn profile_endpoint_serves_snapshot_only_behind_the_feature() {
    let (addr, cancellation, server) = spawn_admin_runtime(super::AdminRuntimeConfig::default());
    let mut client = TcpStream::connect(addr).expect("connect client");
    client
        .write_all(b"GET /_profile HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .expect("write");
    let mut out = Vec::new();
    client.read_to_end(&mut out).expect("read profile");
    let text = String::from_utf8_lossy(&out);
    assert!(text.starts_with("HTTP/1.1 200"), "profile snapshot served: {text:.120}");

    // Second capture inside the 60 s cooldown is refused with 429.
    let mut client2 = TcpStream::connect(addr).expect("connect second");
    client2
        .write_all(b"GET /_profile HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .expect("write second");
    let mut out2 = Vec::new();
    client2.read_to_end(&mut out2).expect("read cooldown");
    let text2 = String::from_utf8_lossy(&out2);
    assert!(text2.starts_with("HTTP/1.1 429"), "cooldown refuses recapture: {text2:.120}");
    assert!(text2.to_ascii_lowercase().contains("retry-after: 60"), "retry-after present: {text2:.160}");
    cancellation.cancel();
    assert!(server.join().expect("join").is_ok());
}

#[cfg(feature = "profiling")]
#[test]
fn profile_path_is_renameable_and_disableable_via_probe_config() {
    use orion_mux::mux::{ProbeConfig, ProbeKind};
    let mut config = ProbeConfig::new();
    assert_eq!(config.path_for(ProbeKind::Profile), Some("/_profile"));
    config.set(ProbeKind::Profile, Some("/_diag"));
    assert_eq!(config.path_for(ProbeKind::Profile), Some("/_diag"));
    config.set(ProbeKind::Profile, None);
    assert_eq!(config.path_for(ProbeKind::Profile), None, "disabled profile has no path");
}

#[cfg(not(feature = "profiling"))]
#[test]
fn profile_endpoint_is_absent_without_the_feature() {
    let (addr, cancellation, server) = spawn_admin_runtime(super::AdminRuntimeConfig::default());
    let mut client = TcpStream::connect(addr).expect("connect client");
    client
        .write_all(b"GET /_profile HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .expect("write");
    let mut out = Vec::new();
    client.read_to_end(&mut out).expect("read profile");
    let text = String::from_utf8_lossy(&out);
    assert!(text.starts_with("HTTP/1.1 404"), "no profile surface without the feature: {text:.120}");
    cancellation.cancel();
    assert!(server.join().expect("join").is_ok());
}

#[cfg(all(feature = "resilience", feature = "toml-config"))]
#[tokio::test]
async fn config_endpoint_renders_effective_fields_only_when_installed() {
    use super::AdminRuntimeConfig;
    use super::render::render_admin_response;
    use crate::config_reload::OperationalConfig;
    use crate::http_server::HttpRequest;
    use std::collections::BTreeMap;

    let config = OperationalConfig::try_new(
        128,
        64,
        600,
        vec![String::from("feature-x")],
        vec![String::from("https://app.example.com")],
        vec![String::from("10.0.0.0/8")],
        String::from("info"),
    )
    .expect("valid operational config");
    let runtime = AdminRuntimeConfig {
        operational_config: Some(config),
        ..AdminRuntimeConfig::default()
    };
    let request = |method: &str| HttpRequest {
        method: String::from(method),
        path: String::from("/_config"),
        headers: BTreeMap::new(),
        body: Vec::new(),
        is_http2: false,
    };
    let (status, headers, body) =
        render_admin_response(&request("GET"), &runtime, &orion_contracts::CancellationToken::new()).await;
    assert_eq!(status, 200);
    assert!(headers.iter().any(|(n, v)| n == "content-type" && v == "application/json"), "{headers:?}");
    assert!(headers.iter().any(|(n, v)| n == "cache-control" && v == "no-store"), "{headers:?}");
    let text = String::from_utf8_lossy(&body);
    for key in [
        "\"max_connections\":128",
        "\"max_concurrent_requests\":64",
        "\"rate_limit_per_minute\":600",
        "\"disabled_features\":[\"feature-x\"]",
        "\"cors_origins\":[\"https://app.example.com\"]",
        "\"trusted_proxies\":[\"10.0.0.0/8\"]",
        "\"log_level\":\"info\"",
    ] {
        assert!(text.contains(key), "missing {key} in {text}");
    }
    assert_eq!(text.matches(",\"").count(), 6, "exactly the seven effective fields: {text}");

    let (status, _, _) =
        render_admin_response(&request("POST"), &runtime, &orion_contracts::CancellationToken::new()).await;
    assert_eq!(status, 405);

    let bare = AdminRuntimeConfig::default();
    let (status, _, _) =
        render_admin_response(&request("GET"), &bare, &orion_contracts::CancellationToken::new()).await;
    assert_eq!(status, 404, "no installed config means no /_config surface");
}

#[tokio::test]
    async fn metrics_body_includes_sampled_process_stats_when_reporter_attached() {
        use std::collections::BTreeMap;

        use super::render::render_admin_response;
        use crate::http_server::{AdminRuntimeConfig, HttpRequest};
        let reporter = std::sync::Arc::new(crate::stats_reporter::StatsReporter::new(std::sync::Arc::new(|| 250)));
        let runtime = AdminRuntimeConfig {
            stats_reporter: Some(reporter),
            ..AdminRuntimeConfig::default()
        };
        let request = HttpRequest {
            method: String::from("GET"),
            path: String::from("/metrics"),
            headers: BTreeMap::new(),
            body: Vec::new(),
            is_http2: false,
        };
        let (status, _headers, body) = render_admin_response(&request, &runtime, &orion_contracts::CancellationToken::new()).await;
        assert_eq!(status, 200);
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("orion_process_cpu_milli 250"), "sampled process stats appended: {text}");
    }

#[tokio::test]
async fn admin_pprof_routes_serve_configured_capture_port() {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use super::render::render_admin_response;
    use crate::http_server::{AdminRuntimeConfig, HttpRequest};
    use crate::profiling::{ProfileCapturePort, ProfileFormat};

    struct StubProfiler;
    impl ProfileCapturePort for StubProfiler {
        fn capture_profile(&self, format: ProfileFormat, seconds: u32) -> Result<Vec<u8>, orion_contracts::DomainError> {
            if !(1..=30).contains(&seconds) {
                return Err(orion_contracts::DomainError::new(orion_contracts::ErrorKind::InvalidInput, "STUB_SECONDS_OUT_OF_RANGE", "seconds out of range"));
            }
            Ok(match format {
                ProfileFormat::Flamegraph => b"<svg>stub</svg>".to_vec(),
                ProfileFormat::Protobuf => vec![0x0a, 0x03, 1, 2, 3],
            })
        }
    }

    let runtime = AdminRuntimeConfig { profiler: Some(Arc::new(StubProfiler)), ..AdminRuntimeConfig::default() };
    let req = |method: &str, path: &str| HttpRequest {
        method: String::from(method),
        path: String::from(path),
        headers: BTreeMap::new(),
        body: Vec::new(),
        is_http2: false,
    };
    let (status, _, body) = render_admin_response(&req("GET", "/debug/pprof/"), &runtime, &orion_contracts::CancellationToken::new()).await;
    assert_eq!(status, 200, "index served");
    assert!(String::from_utf8_lossy(&body).contains("flamegraph"), "index lists the formats");

    let (status, headers, body) = render_admin_response(&req("GET", "/debug/pprof/flamegraph?seconds=2"), &runtime, &orion_contracts::CancellationToken::new()).await;
    assert_eq!(status, 200, "flamegraph capture served");
    assert!(headers.iter().any(|(n, v)| n == "content-type" && v == "image/svg+xml"), "{headers:?}");
    assert_eq!(body, b"<svg>stub</svg>");

    let (status, _, _) = render_admin_response(&req("GET", "/debug/pprof/profile"), &runtime, &orion_contracts::CancellationToken::new()).await;
    assert_eq!(status, 429, "shared cooldown applies across pprof captures");

    let fresh = AdminRuntimeConfig { profiler: Some(Arc::new(StubProfiler)), ..AdminRuntimeConfig::default() };
    fresh.profile_last_capture_secs.store(0, std::sync::atomic::Ordering::SeqCst);
    let (status, _, _) = render_admin_response(&req("GET", "/debug/pprof/profile?seconds=99"), &fresh, &orion_contracts::CancellationToken::new()).await;
    assert_eq!(status, 400, "out-of-range seconds refused before capture");
    let (status, _, _) = render_admin_response(&req("POST", "/debug/pprof/flamegraph"), &fresh, &orion_contracts::CancellationToken::new()).await;
    assert_eq!(status, 405, "only GET captures");

    let cooling = AdminRuntimeConfig {
        profiler: Some(Arc::new(StubProfiler)),
        profile_cooldown_secs: 3600,
        ..AdminRuntimeConfig::default()
    };
    let now_secs = crate::access_log::unix_ms_u64() / 1_000;
    cooling.profile_last_capture_secs.store(now_secs, std::sync::atomic::Ordering::SeqCst);
    let (status, headers, _) = render_admin_response(&req("GET", "/debug/pprof/profile"), &cooling, &orion_contracts::CancellationToken::new()).await;
    assert_eq!(status, 429, "chosen cooldown still active");
    let retry_after: u64 = headers.iter().find(|(n, _)| n == "retry-after").and_then(|(_, v)| v.parse().ok()).expect("retry-after header");
    assert!(retry_after > 3_000, "retry-after reflects the chosen cooldown: {retry_after}");

    let bare = AdminRuntimeConfig::default();
    let (status, _, _) = render_admin_response(&req("GET", "/debug/pprof/flamegraph"), &bare, &orion_contracts::CancellationToken::new()).await;
    assert_eq!(status, 404, "no profiler configured means no pprof surface");
}

#[test]
fn admin_body_cap_rejects_oversized_requests_before_dispatch() {
    use std::net::TcpStream as StdTcpStream;

    use crate::http_server::AdminRuntimeConfig;

    fn roundtrip(runtime: AdminRuntimeConfig) -> String {
        let (addr, cancellation, server) = spawn_admin_runtime(runtime);
        let mut stream = StdTcpStream::connect(addr).expect("connect admin");
        stream.set_read_timeout(Some(std::time::Duration::from_secs(5))).expect("read timeout");
        let body = "x".repeat(200);
        stream
            .write_all(format!("POST /metrics HTTP/1.1\r\nhost: localhost\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).as_bytes())
            .expect("write request");
        let mut raw = String::new();
        stream.read_to_string(&mut raw).expect("read response");
        cancellation.cancel();
        let _ = server.join();
        raw
    }

    let capped = roundtrip(AdminRuntimeConfig { max_body_bytes: 64, ..AdminRuntimeConfig::default() });
    assert!(capped.contains("413"), "body over the admin cap rejected before dispatch: {}", &capped[..capped.len().min(200)]);

    let defaulted = roundtrip(AdminRuntimeConfig::default());
    assert!(defaulted.contains("405"), "same body under the default cap reaches the handler: {}", &defaulted[..defaulted.len().min(200)]);
}

#[test]
fn slo_families_are_absent_from_admin_metrics_without_slo_opt_in() {
    use std::net::TcpStream as StdTcpStream;

    use crate::http_server::AdminRuntimeConfig;

    fn metrics(runtime: AdminRuntimeConfig) -> String {
        let (addr, cancellation, server) = spawn_admin_runtime(runtime);
        let mut stream = StdTcpStream::connect(addr).expect("connect admin");
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n")
            .expect("write request");
        let mut raw = String::new();
        std::io::Read::read_to_string(&mut stream, &mut raw).expect("read metrics");
        cancellation.cancel();
        let _ = server.join();
        raw
    }

    let without_slo = metrics(AdminRuntimeConfig::default());
    assert!(without_slo.starts_with("HTTP/1.1 200"), "metrics served");
    assert!(!without_slo.contains("orion_slo_window_requests"), "SLO families absent by default");

    assert!(!without_slo.contains("orion_slo_allowed_errors"), "no SLO budget families without opt-in");
}

#[test]
fn admin_authorizer_guards_every_admin_family_at_the_listener() {
    use std::net::TcpStream as StdTcpStream;

    use orion_contracts::{DomainError, ErrorKind};

    use crate::admin_auth::AdminAuthorizer;
    use crate::http_server::{AdminRuntimeConfig, HttpRequest};

    struct Bearer;

    impl AdminAuthorizer for Bearer {
        fn authorize(&self, request: &HttpRequest) -> Result<(), DomainError> {
            let ok = request.headers.get("authorization").is_some_and(|v| v == "Bearer test-token");
            if ok {
                Ok(())
            } else {
                Err(DomainError::new(ErrorKind::Unauthorized, "ADMIN_TOKEN_REQUIRED", "admin token required"))
            }
        }
    }

    enum Auth {
        Anonymous,
        Bearer,
    }

    fn status(runtime: &AdminRuntimeConfig, path: &str, auth: &Auth) -> u16 {
        let (addr, cancellation, server) = spawn_admin_runtime(runtime.clone());
        let mut stream = StdTcpStream::connect(addr).expect("connect admin");
        stream.set_read_timeout(Some(std::time::Duration::from_secs(5))).expect("read timeout");
        let auth_header = match auth {
            Auth::Anonymous => "",
            Auth::Bearer => "authorization: Bearer test-token\r\n",
        };
        stream
            .write_all(format!("GET {path} HTTP/1.1\r\nhost: localhost\r\n{auth_header}connection: close\r\n\r\n").as_bytes())
            .expect("write request");
        let mut raw = String::new();
        std::io::Read::read_to_string(&mut stream, &mut raw).expect("read response");
        cancellation.cancel();
        let _ = server.join();
        raw.split_whitespace().nth(1).and_then(|code| code.parse().ok()).expect("status code")
    }

    let runtime = AdminRuntimeConfig { authorizer: Some(std::sync::Arc::new(Bearer)), ..AdminRuntimeConfig::default() };
    for path in [
        "/metrics", "/_metrics", "/_version", "/_config", "/_profile",
        "/debug/pprof/", "/_health", "/_live", "/_ready",
    ] {
        assert_eq!(status(&runtime, path, &Auth::Anonymous), 401, "anonymous denied on {path}");
        assert_ne!(status(&runtime, path, &Auth::Bearer), 401, "authorized request passes guard on {path}");
    }
}

#[tokio::test]
async fn admin_metrics_renders_per_provider_vitals() {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use crate::admission::ProviderVitals;
    use crate::http_server::{AdminRuntimeConfig, HttpRequest};
    use super::render::render_admin_response;
    use orion_runtime::{ProviderCatalog, Scope};

    #[derive(Debug)]
    struct Database;
    let mut catalog = ProviderCatalog::new();
    catalog
        .try_register::<Database, _>(Scope::Singleton, Vec::new(), || Database)
        .expect("register provider");
    let _ = catalog.try_resolve::<Database>();

    let runtime = AdminRuntimeConfig {
        metrics: Some(Arc::new(ProviderVitals::new())),
        container: Some(Arc::new(std::sync::Mutex::new(catalog))),
        ..AdminRuntimeConfig::default()
    };
    let req = HttpRequest {
        method: String::from("GET"),
        path: String::from("/_metrics"),
        headers: BTreeMap::new(),
        body: Vec::new(),
        is_http2: false,
    };
    let (status, _, body) =
        render_admin_response(&req, &runtime, &orion_contracts::CancellationToken::new()).await;
    assert_eq!(status, 200);
    let text = String::from_utf8(body).expect("utf8 metrics");
    assert!(text.contains("\"providers\":["), "per-provider breakdown rendered: {text}");
    assert!(text.contains("\"constructs\":1"), "successful construction counted: {text}");
}
