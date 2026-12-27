//! Scenario, adversarial, and property tests for `ProtocolMux`, MCP, UDP, and `TestHarness`.

use std::collections::BTreeMap;
use std::io::Read;

use orion_contracts::{
    BoxFuture, CallContext, DomainError, ErrorKind, OperationCall, OperationInvoker,
    OperationOutput,
};
use orion_adapters::{JsonRpcErrorCode, McpOriginGuard, is_jsonrpc_notification}; use orion_harness::{EventRecorder, HarnessRedirectPolicy, HarnessResponse, PolicyMatrix, TestHarness, TestMesh, TokenForger}; use orion_mux::{DetectedProtocol, HttpProtocolAdapter, IncrementalSniffer, MatchPriority, PrefixedIo, ProbeState, ProtocolMux, RapidResetGuard, SniffDecision, StreamProtocolAdapter, UdpAntiAmplificationGuard}; use orion_server::invoke_operation_pipeline;
use orion_security::AllowedHosts;

struct RestAdapter;
impl HttpProtocolAdapter for RestAdapter {
    fn name(&self) -> &'static str {
        "rest"
    }
    fn matches_http(&self, _method: &str, _path: &str, _upgrade: Option<&str>) -> MatchPriority {
        MatchPriority::Fallback
    }
}

struct GrpcAdapter;
impl HttpProtocolAdapter for GrpcAdapter {
    fn name(&self) -> &'static str {
        "grpc"
    }
    fn matches_http(&self, method: &str, path: &str, _upgrade: Option<&str>) -> MatchPriority {
        if method == "POST" && path.starts_with("/orion.v1.") {
            MatchPriority::Dedicated
        } else {
            MatchPriority::NoMatch
        }
    }
}

struct TlsStreamAdapter;
impl StreamProtocolAdapter for TlsStreamAdapter {
    fn name(&self) -> &'static str {
        "tls"
    }
    fn sniff(&self, prefix: &[u8]) -> SniffDecision {
        if prefix.first() == Some(&0x16) {
            SniffDecision::Matched
        } else {
            SniffDecision::NoMatch
        }
    }
}

struct EchoInvoker;
impl OperationInvoker for EchoInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            Ok(OperationOutput {
                status: 200,
                payload: call.payload,
                metadata: call.metadata,
            })
        })
    }
}

#[test]
fn mux_sniffer_prefixed_io_goaway_udp_and_mcp() {
    let mut sniffer = IncrementalSniffer::new();
    assert_eq!(sniffer.feed(b"PRI * "), DetectedProtocol::NeedMore);
    assert_eq!(
        sniffer.feed(b"HTTP/2.0\r\n\r\nSM\r\n\r\n"),
        DetectedProtocol::Http2Cleartext
    );
    let prefix = sniffer.into_prefix();
    let mut io = PrefixedIo::new(prefix, &b"FRAMES"[..]);
    let mut full = Vec::new();
    io.read_to_end(&mut full).expect("prefixed read");
    assert!(full.ends_with(b"FRAMES"));

    let mut rr = RapidResetGuard::new(1, 1_000);
    assert!(rr.record_reset_or_goaway(10, 1).is_ok());
    let goaway = rr.record_reset_or_goaway(11, 3).unwrap_err();
    assert_eq!(goaway.error_code, 0x0b);
    assert_eq!(goaway.last_stream_id, 3);

    let mut udp = UdpAntiAmplificationGuard::new(3);
    udp.record_rx("198.51.100.1", 100);
    assert!(udp.try_tx("198.51.100.1", 300).is_ok());
    assert_eq!(
        udp.try_tx("198.51.100.1", 1).unwrap_err().kind(),
        ErrorKind::RateLimited
    );

    let mcp = McpOriginGuard::new(["https://ui.example.test"])
        .with_allowed_hosts(AllowedHosts::new(["api.example.test"]))
        .with_max_batch_size(4);
    assert!(
        mcp.validate_request(
            Some("api.example.test"),
            Some("https://ui.example.test"),
            Some("sess-1"),
            Some("sess-1"),
            2,
        )
        .is_ok()
    );
    assert_eq!(
        mcp.validate_request(
            Some("evil.example.test"),
            Some("https://ui.example.test"),
            Some("sess-1"),
            Some("sess-1"),
            2,
        )
        .unwrap_err()
        .kind(),
        ErrorKind::Forbidden
    );
    #[expect(clippy::as_conversions, reason = "fieldless enum discriminant")]
    let parse_code = JsonRpcErrorCode::ParseError as i32;
    assert_eq!(parse_code, -32_700);
    assert!(is_jsonrpc_notification(None));

    let mut mux = ProtocolMux::new();
    mux.register_http(Box::new(RestAdapter));
    mux.register_http(Box::new(GrpcAdapter));
    mux.register_stream(Box::new(TlsStreamAdapter));
    assert_eq!(mux.route_http("POST", "/orion.v1.Auth/Login", None), Some("grpc"));
    assert_eq!(mux.route_http("GET", "/health", None), Some("rest"));
    assert_eq!(mux.route_stream(&[0x16, 0x03]), Some("tls"));
    assert_eq!(ProtocolMux::handle_admin_probe("/_ready", ProbeState::Draining), Some((503, "draining")));
}

#[test]
fn test_harness_pipeline_mesh_and_matrix() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("rt");
    rt.block_on(async {
        let cancelled = TestHarness::pre_cancelled_context();
        let err = invoke_operation_pipeline(
            &cancelled,
            &EchoInvoker,
            OperationCall {
                operation: String::from("op"),
                payload: vec![],
                metadata: BTreeMap::new(),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), "OP_CANCELLED");

        let counts = TestHarness::run_with_barrier(4, |i| async move { i + 1 }).await;
        assert_eq!(counts, vec![1, 2, 3, 4]);

        let harness = TestHarness::new()
            .override_port("rest", 18_080)
            .with_redirect_policy(HarnessRedirectPolicy::NoFollow);
        assert_eq!(harness.get_port_override("rest"), Some(18_080));

        let resp = harness
            .request_rest("GET", "/orders", b"", |_, _, _| HarnessResponse {
                status: 200,
                headers: BTreeMap::from([(String::from("set-cookie"), String::from("sid=opaque"))]),
                body: b"ok".to_vec(),
            })
            .expect("rest");
        resp.assert_header_absent("x-internal-stack").expect("absent");
        resp.assert_header_not_contains("set-cookie", "user-secret")
            .expect("opaque");
        assert_eq!(
            harness.request_raw(b"raw", <[u8]>::to_vec).expect("raw"),
            b"raw"
        );

        let shutdown_handle = harness.shutdown_handle();
        harness.drain(10).await.expect("clean drain");
        assert!(shutdown_handle.load(std::sync::atomic::Ordering::Acquire));
    });

    let mut recorder = EventRecorder::default();
    assert!(recorder.drive_until(5, |r| r.record("tick"), |ev| ev.len() == 3));
    assert!(TokenForger::bearer_for("u1", "admin").contains("u1"));
    let mut mesh = TestMesh::default();
    mesh.send("node-a", "node-b", b"ping".to_vec());
    assert_eq!(mesh.recv("node-a", "node-b"), vec![b"ping".to_vec()]);
    let mut matrix = PolicyMatrix::default();
    matrix.expect("guest", "/admin", 403);
    matrix.verify("guest", "/admin", 403).expect("matrix");
}

#[test]
#[cfg(feature = "http3")]
fn protocol_mux_registers_h3_adapter_and_emits_goaway() {
    use orion_adapters::H3ProtocolAdapter;
    use orion_transport_h3::HandshakePhase;

    let adapter = H3ProtocolAdapter::new(8443);
    assert_eq!(adapter.alt_svc_header(), "h3=\":8443\"; ma=86400");
    assert!(adapter.check_qpack_size(128).is_ok());
    assert!(adapter.check_qpack_size(32_768).is_err());
    assert_eq!(
        format!("{:?}", adapter.check_zero_rtt("POST", HandshakePhase::EarlyData0Rtt)),
        "RejectTooEarly425"
    );
    let goaway = adapter.drain_goaway(4, 1_000, 10).expect("goaway");
    assert_eq!(goaway, vec![0x07, 0x01, 0x04]);

    adapter.accept_stream(4).expect("accept stream 4");
    adapter.finish_stream();
    let frame = adapter.drain_goaway(4, 100, 10).expect("goaway frame");
    assert_ne!(frame, Vec::new(), "GOAWAY frame must not be empty");
    assert!(adapter.accept_stream(8).is_err());
    let mut mux = ProtocolMux::new();
    mux.register_http(Box::new(adapter));
    assert_eq!(mux.route_http("GET", "/h3/ping", None), Some("http3"));
    assert_eq!(mux.route_http("GET", "/any", Some("h3")), Some("http3"));
}

#[test]
fn grpc_content_type_dispatch_is_h2_only_and_delimited() {
    use orion_mux::{HttpTransportVersion, ProtocolMux};

    let mux = ProtocolMux::new();
    let request_body = vec![0_u8, 0, 0, 0, 4, b'p', b'i', b'n', b'g'];
    let mut headers = BTreeMap::new();
    headers.insert(String::from("content-type"), String::from("APPLICATION/GRPC+proto"));
    assert_eq!(
        mux.route_http_with_headers("POST", "/x", &headers),
        Some("grpc")
    );
    for value in ["application/grpc", "application/grpc;charset=utf-8"] {
        let mut candidate = BTreeMap::new();
        candidate.insert(String::from("content-type"), String::from(value));
        assert_eq!(
            mux.route_http_with_headers("POST", "/x", &candidate),
            Some("grpc"),
            "{value} must match"
        );
    }
    for value in ["application/grpcx", "application/grpc-extra", "application/json"] {
        let mut candidate = BTreeMap::new();
        candidate.insert(String::from("content-type"), String::from(value));
        assert_ne!(
            mux.route_http_with_headers("POST", "/x", &candidate),
            Some("grpc"),
            "{value} must not match"
        );
    }
    let accepted = mux
        .dispatch_http_with_headers("POST", &request_body, &headers, HttpTransportVersion::Http2)
        .expect("h2 dispatch")
        .expect("h2 accepted");
    assert_eq!(accepted.status, 200);
    assert_eq!(accepted.body, request_body, "real gRPC frame must roundtrip");
    assert_eq!(
        accepted.headers.get("grpc-status").map(String::as_str),
        Some("0")
    );
    let rejected = mux
        .dispatch_http_with_headers("POST", &request_body, &headers, HttpTransportVersion::Http1)
        .expect("h1 dispatch");
    assert_eq!(
        rejected.expect_err("h1 rejected").code(),
        "GRPC_HTTP1_REJECTED"
    );
    let mut spoofed = headers.clone();
    spoofed.insert(String::from(":version"), String::from("HTTP/2"));
    let spoofed = mux
        .dispatch_http_with_headers("POST", &request_body, &spoofed, HttpTransportVersion::Http1)
        .expect("spoof dispatch");
    assert_eq!(
        spoofed.expect_err("header spoof rejected").code(),
        "GRPC_HTTP1_REJECTED"
    );
}
