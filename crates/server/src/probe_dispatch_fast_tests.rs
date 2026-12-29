use super::*;
use crate::probe_state::KubeProbeState;
use std::collections::BTreeMap;
use std::sync::Arc;

fn request(method: &str, path: &str, body: &[u8], headers: &[(&str, &str)]) -> HttpRequest {
    HttpRequest {
        method: method.to_owned(),
        path: path.to_owned(),
        headers: headers
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect::<BTreeMap<String, String>>(),
        body: body.to_vec(),
        is_http2: false,
    }
}

fn policies_with_probes() -> crate::route_policies::RoutePolicies {
    crate::route_policies::RoutePolicies {
        kube_probes: Some(Arc::new(KubeProbeState::new())),
        ..crate::route_policies::RoutePolicies::default()
    }
}

#[test]
fn fast_probe_write_honors_the_configured_header_casing() {
    tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime").block_on(async {
        let mut policies = policies_with_probes();
        policies.header_case = crate::server_config::HeaderCasePolicy::Title;
        let targets = crate::http_targets::ConnectionTargets {
            mux: Arc::new(orion_mux::mux::ProtocolMux::new()),
            invoker: Arc::new(orion_harness::harness_stub::StubInvoker::new(orion_contracts::OperationOutput { status: 200, payload: Vec::new(), metadata: BTreeMap::new() })),
            factory: Arc::new(crate::pipeline::Pipeline::new),
            admission: None,
            policies: Arc::new(policies),
            cancellation: orion_contracts::CancellationToken::new(),
            hooks: None,
            transport_security: crate::http_version::TransportSecurity::Plain,
            peer_credentials: None,
        };
        // invoker slot only needs a value; the fast path never calls it.
        let req = request("GET", "/livez", b"", &[]);
        let (client, mut server) = tokio::io::duplex(4_096);
        let mut client = client;
        let outcome = try_handle_fast_probe(&mut server, &req, &targets, 1, None, std::time::Instant::now(), std::time::Instant::now(), 1).await;
        assert!(outcome.is_some(), "fast probe handled");
        drop(server);
        let mut bytes = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut client, &mut bytes).await.expect("drain probe response");
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("Content-Type:"), "title casing reaches the probe fast path: {text}");
        assert!(!text.contains("content-type:"), "lowercase leaks nowhere: {text}");
    });
}

#[test]
fn fast_path_accepts_only_bare_get_probes_with_configured_state() {
    let policies = policies_with_probes();
    let live = request("GET", "/livez", b"", &[]);
    let out = fast_get_probe_response(&live, &policies).expect("live probe takes the fast path");
    assert_eq!(out.0, 200, "live probe status");
    assert_eq!(out.1, b"alive", "live probe payload");
    assert!(
        fast_get_probe_response(&request("GET", "/livez", b"x", &[]), &policies).is_none(),
        "a probe with a body must keep the full path"
    );
    assert!(
        fast_get_probe_response(
            &request("GET", "/livez", b"", &[("transfer-encoding", "chunked")]),
            &policies
        )
        .is_none(),
        "a chunked probe must keep the full path"
    );
    assert!(
        fast_get_probe_response(
            &request("GET", "/livez", b"", &[("upgrade", "websocket")]),
            &policies
        )
        .is_none(),
        "an upgrade-shaped probe must keep the full path"
    );
    assert!(
        fast_get_probe_response(&request("HEAD", "/livez", b"", &[]), &policies).is_none(),
        "HEAD probes keep the full path"
    );
    assert!(
        fast_get_probe_response(
            &request("GET", "/livez", b"", &[("origin", "https://evil.example.com")]),
            &policies,
        )
        .is_none(),
        "a CORS-shaped probe keeps the full CORS path"
    );
    assert!(
        fast_get_probe_response(
            &request("GET", "/livez", b"", &[("access-control-request-method", "GET")]),
            &policies,
        )
        .is_none(),
        "a preflight-shaped probe keeps the full CORS path"
    );
    assert!(
        fast_get_probe_response(&request("GET", "/other", b"", &[]), &policies).is_none(),
        "non-probe paths keep the full path"
    );
    assert!(
        fast_get_probe_response(&live, &crate::route_policies::RoutePolicies::default()).is_none(),
        "without configured probes the invoker keeps receiving /livez"
    );
}

#[test]
fn cached_probe_response_matches_the_generic_renderer() {
    use crate::http_io::ConnectionDisposition;
    use crate::http_version::TransportSecurity;
    use crate::server_config::HeaderCasePolicy;

    let extra = BTreeMap::from([(String::from("content-type"), String::from("text/plain"))]);
    for (status, body) in [(200_u16, b"alive".as_slice()), (503_u16, b"unhealthy".as_slice())] {
        let expected_head = crate::http_io::format_response_head_styled(
            status,
            Some(body.len()),
            &extra,
            TransportSecurity::Plain,
            ConnectionDisposition::KeepAlive,
            crate::http_io::ResponseVersion::Http11,
            HeaderCasePolicy::Lowercase,
            crate::http_io::ResponseBodyMode::Normal,
            crate::http_io::write::SecurityHeaderDefaults::Enabled,
        );
        let mut expected = expected_head.into_bytes();
        expected.extend_from_slice(body);
        let rendered = cached_probe_response(
            status,
            body,
            TransportSecurity::Plain,
            HeaderCasePolicy::Lowercase,
            ConnectionDisposition::KeepAlive,
        );
        assert_eq!(rendered[..], expected[..], "pre-rendered bytes equal the generic head plus body");
        let again = cached_probe_response(
            status,
            body,
            TransportSecurity::Plain,
            HeaderCasePolicy::Lowercase,
            ConnectionDisposition::KeepAlive,
        );
        assert!(std::sync::Arc::ptr_eq(&rendered, &again), "second call hits the cache entry");
    }
    for (security, casing, disposition) in [
        (TransportSecurity::Tls, HeaderCasePolicy::Title, ConnectionDisposition::Close),
        (TransportSecurity::Tls, HeaderCasePolicy::Lowercase, ConnectionDisposition::KeepAlive),
    ] {
        let body = b"alive".as_slice();
        let expected_head = crate::http_io::format_response_head_styled(
            200,
            Some(body.len()),
            &extra,
            security,
            disposition,
            crate::http_io::ResponseVersion::Http11,
            casing,
            crate::http_io::ResponseBodyMode::Normal,
            crate::http_io::write::SecurityHeaderDefaults::Enabled,
        );
        let mut expected = expected_head.into_bytes();
        expected.extend_from_slice(body);
        let rendered = cached_probe_response(200, body, security, casing, disposition);
        assert_eq!(rendered[..], expected[..], "variant {security:?}/{casing:?}/{disposition:?} matches the generic renderer");
    }
}

#[cfg(feature = "rest")]
#[test]
fn fast_exchange_serves_declared_get_redirect_and_bypasses_cors() {
    use tokio::io::AsyncReadExt as _;
    tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime").block_on(async {
        let mut policies = crate::route_policies::RoutePolicies::default();
        policies.redirects.insert("/legacy", orion_transport_rest::redirect::RedirectStatus::TemporaryRedirect, "/v2/home").expect("redirect rule");
        let targets = crate::http_targets::ConnectionTargets {
            mux: Arc::new(orion_mux::mux::ProtocolMux::new()),
            invoker: Arc::new(orion_harness::harness_stub::StubInvoker::new(orion_contracts::OperationOutput { status: 500, payload: Vec::new(), metadata: BTreeMap::new() })),
            factory: Arc::new(crate::pipeline::Pipeline::new),
            admission: None,
            policies: Arc::new(policies),
            cancellation: orion_contracts::CancellationToken::new(),
            hooks: None,
            transport_security: crate::http_version::TransportSecurity::Plain,
            peer_credentials: None,
        };
        let req = request("GET", "/legacy", b"", &[]);
        let (mut client, mut server) = tokio::io::duplex(4_096);
        let mut scratch = String::new();
        let disp = crate::http_probe::try_handle_fast_exchange(
            &mut server, &req, &targets, 0, None, std::time::Instant::now(), std::time::Instant::now(), 1, crate::http_io::ResponseVersion::Http11, &mut scratch,
        ).await;
        assert_eq!(disp, Some(ConnectionDisposition::KeepAlive), "plain GET redirect handled on fast path");
        drop(server);
        let mut raw = Vec::new();
        client.read_to_end(&mut raw).await.expect("read");
        let text = String::from_utf8(raw).expect("utf8");
        assert!(text.starts_with("HTTP/1.1 307"), "expected 307, got {text}");
        assert!(text.to_ascii_lowercase().contains("location: /v2/home\r\n"), "missing Location: {text}");

        let cors_req = request("GET", "/legacy", b"", &[("origin", "https://app.test")]);
        let (_c2, mut s2) = tokio::io::duplex(4_096);
        let cors_disp = crate::http_probe::try_handle_fast_exchange(
            &mut s2, &cors_req, &targets, 0, None, std::time::Instant::now(), std::time::Instant::now(), 1, crate::http_io::ResponseVersion::Http11, &mut scratch,
        ).await;
        assert!(cors_disp.is_none(), "CORS-shaped GET redirect must fall through to full path");

        let (_c3, mut s3) = tokio::io::duplex(4_096);
        let h10_disp = crate::http_probe::try_handle_fast_exchange(
            &mut s3, &req, &targets, 0, None, std::time::Instant::now(), std::time::Instant::now(), 1, crate::http_io::ResponseVersion::Http10, &mut scratch,
        ).await;
        assert!(h10_disp.is_none(), "HTTP/1.0 redirect must fall through to full HTTP/1.0 path");
    });
}

#[test]
fn call_metadata_mode_minimal_omits_inbound_header_metadata() {
    use orion_contracts::{CallContext, DomainError, OperationCall, OperationInvoker, OperationOutput};
    use orion_contracts::ports::BoxFuture;
    use std::sync::Mutex;

    #[derive(Debug, Default)]
    struct CaptureMeta(Mutex<Vec<BTreeMap<String, String>>>);
    impl OperationInvoker for CaptureMeta {
        fn invoke<'a>(&'a self, _ctx: &'a CallContext, call: OperationCall) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            self.0.lock().expect("lock").push(call.metadata);
            Box::pin(async { Ok(OperationOutput { status: 200, payload: Vec::new(), metadata: BTreeMap::new() }) })
        }
    }

    tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime").block_on(async {
        let cap = Arc::new(CaptureMeta::default());
        let peer: std::net::SocketAddr = "127.0.0.1:8080".parse().expect("peer");
        let mux = orion_mux::mux::ProtocolMux::new();
        let cancel = orion_contracts::CancellationToken::new();
        let mut req_full = request("GET", "/ping", b"", &[("x-custom", "val")]);
        let full_pol = crate::route_policies::RoutePolicies::default();
        let _ = crate::http_dispatch::dispatch_with_peer(&mux, cap.as_ref(), &crate::pipeline::Pipeline::new, &mut req_full, peer, &full_pol, &cancel, None).await.expect("full ok");
        let mut req_min = request("GET", "/ping", b"", &[("x-custom", "val")]);
        let min_pol = crate::route_policies::RoutePolicies { call_metadata_mode: crate::CallMetadataMode::Minimal, ..crate::route_policies::RoutePolicies::default() };
        let _ = crate::http_dispatch::dispatch_with_peer(&mux, cap.as_ref(), &crate::pipeline::Pipeline::new, &mut req_min, peer, &min_pol, &cancel, None).await.expect("minimal ok");
        let captured = cap.0.lock().expect("lock");
        assert_eq!(captured[0].get("http.header.x-custom").map(String::as_str), Some("val"), "Full mode populates header metadata");
        assert!(captured[1].is_empty(), "Minimal mode skips header metadata allocation");
    });
}
