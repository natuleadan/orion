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
            policies,
            cancellation: orion_contracts::CancellationToken::new(),
            hooks: None,
            transport_security: crate::http_version::TransportSecurity::Plain,
            peer_credentials: None,
        };
        // invoker slot only needs a value; the fast path never calls it.
        let req = request("GET", "/livez", b"", &[]);
        let (client, mut server) = tokio::io::duplex(4_096);
        let mut client = client;
        let outcome = try_handle_fast_probe(&mut server, &req, &targets, 1, None, std::time::Instant::now(), std::time::Instant::now()).await;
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
