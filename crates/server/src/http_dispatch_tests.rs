//! Unit tests for `http_dispatch::effective_client_ip` proxy-chain resolution.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use super::{effective_client_ip, sanitize_inbound};
use crate::HttpRequest;
use orion_mux::mux::{HttpAdapterResponse, HttpProtocolAdapter, MatchPriority, ProtocolMux};
use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, DomainError, OperationCall, OperationInvoker,
    OperationOutput,
};
use std::sync::Arc;

use crate::route_policies::RoutePolicies;

fn req_with_xff(xff: &str) -> HttpRequest {
    HttpRequest {
        method: String::from("GET"),
        path: String::from("/orders"),
        headers: BTreeMap::from([(String::from("x-forwarded-for"), String::from(xff))]),
        body: Vec::new(),
        is_http2: false,
    }
}

struct DummyInvoker;

impl OperationInvoker for DummyInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            Ok(OperationOutput { status: 200, payload: Vec::new(), metadata: BTreeMap::new() })
        })
    }
}

struct ApiProbe;

impl HttpProtocolAdapter for ApiProbe {
    fn name(&self) -> &'static str {
        "api-probe"
    }
    fn matches_http(&self, method: &str, path: &str, _upgrade: Option<&str>) -> MatchPriority {
        if method == "GET" && path == "/data" {
            MatchPriority::Dedicated
        } else {
            MatchPriority::NoMatch
        }
    }
    fn handle_http(
        &self,
        _method: &str,
        _path: &str,
        _body: &[u8],
        _headers: &BTreeMap<String, String>,
        _invoker: Option<&dyn OperationInvoker>,
    ) -> Option<Result<HttpAdapterResponse, DomainError>> {
        Some(Ok(HttpAdapterResponse { status: 200, body: b"ok".to_vec(), headers: BTreeMap::new() }))
    }
    fn routes_metadata(&self) -> &'static [(&'static str, &'static str)] {
        &[("GET", "/data")]
    }
}

struct BraceProbe;

impl HttpProtocolAdapter for BraceProbe {
    fn name(&self) -> &'static str {
        "brace-probe"
    }
    fn matches_http(&self, method: &str, path: &str, _upgrade: Option<&str>) -> MatchPriority {
        if method == "GET" && orion_mux::http_util::pattern_matches("/orders/{id}", path) {
            MatchPriority::Dedicated
        } else {
            MatchPriority::NoMatch
        }
    }
    fn handle_http(
        &self,
        _method: &str,
        _path: &str,
        _body: &[u8],
        _headers: &BTreeMap<String, String>,
        _invoker: Option<&dyn OperationInvoker>,
    ) -> Option<Result<HttpAdapterResponse, DomainError>> {
        Some(Ok(HttpAdapterResponse { status: 200, body: b"ok".to_vec(), headers: BTreeMap::new() }))
    }
    fn routes_metadata(&self) -> &'static [(&'static str, &'static str)] {
        &[("GET", "/orders/{id}")]
    }
}

struct ColonProbe;

impl HttpProtocolAdapter for ColonProbe {
    fn name(&self) -> &'static str {
        "colon-probe"
    }
    fn matches_http(&self, method: &str, path: &str, _upgrade: Option<&str>) -> MatchPriority {
        let bare = path.split('?').next().unwrap_or(path);
        if method == "GET" && bare.starts_with("/orders/") && bare.split('/').count() == 3 {
            MatchPriority::Dedicated
        } else {
            MatchPriority::NoMatch
        }
    }
    fn handle_http(
        &self,
        _method: &str,
        _path: &str,
        _body: &[u8],
        _headers: &BTreeMap<String, String>,
        _invoker: Option<&dyn OperationInvoker>,
    ) -> Option<Result<HttpAdapterResponse, DomainError>> {
        Some(Ok(HttpAdapterResponse { status: 200, body: b"ok".to_vec(), headers: BTreeMap::new() }))
    }
    fn routes_metadata(&self) -> &'static [(&'static str, &'static str)] {
        &[("GET", "/orders/:id")]
    }
}

fn fallback_policies() -> RoutePolicies {
    use crate::route_policies::{HandlerSlot, RoutePolicies};

    RoutePolicies {
        not_found_handler: Some(HandlerSlot(Arc::new(|req: &HttpRequest| {
            (404, format!("custom-missing:{}", req.path).into_bytes(), BTreeMap::new())
        }))),
        method_not_allowed_handler: Some(HandlerSlot(Arc::new(|_req: &HttpRequest, allow: &str| {
            (405, format!("custom-405:{allow}").into_bytes(), BTreeMap::new())
        }))),
        ..RoutePolicies::default()
    }
}

#[test]
fn xff_three_proxy_chain_walks_right_to_left_skipping_trusted_only() {
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4)), 8080);
    let three_trusted = crate::proxy_trust::parse_trusted_cidrs(&[
        String::from("10.0.0.4/32"),
        String::from("10.0.0.3/32"),
        String::from("10.0.0.2/32"),
    ]);
    let req = req_with_xff("203.0.113.9, 198.51.100.7, 10.0.0.2, 10.0.0.3");
    assert_eq!(effective_client_ip(peer, &req, &three_trusted, "x-forwarded-for"), "198.51.100.7");

    // Only the direct peer (1 of 3) is trusted -> stops at rightmost untrusted proxy 10.0.0.3.
    let one_trusted = crate::proxy_trust::parse_trusted_cidrs(&[String::from("10.0.0.4/32")]);
    assert_eq!(effective_client_ip(peer, &req, &one_trusted, "x-forwarded-for"), "10.0.0.3");

    // Untrusted peer ignores X-Forwarded-For completely.
    let untrusted_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)), 8080);
    assert_eq!(effective_client_ip(untrusted_peer, &req, &three_trusted, "x-forwarded-for"), "192.0.2.50");

    // Malformed hop fails closed to peer IP.
    let malformed = req_with_xff("not-an-ip, 10.0.0.3");
    assert_eq!(effective_client_ip(peer, &malformed, &three_trusted, "x-forwarded-for"), "10.0.0.4");
}

#[test]
fn recorded_status_maps_write_failure_to_499() {
    use super::finish_impl::WriteOutcome;
    assert_eq!(super::finish_impl::recorded_status(200, WriteOutcome::Failed), 499);
    assert_eq!(super::finish_impl::recorded_status(503, WriteOutcome::Failed), 499);
    assert_eq!(super::finish_impl::recorded_status(200, WriteOutcome::Completed), 200);
    assert_eq!(super::finish_impl::recorded_status(404, WriteOutcome::Completed), 404);
}

#[test]
fn transport_budget_exempts_upgrade_sse_and_declared_prefixes() {
    use std::collections::BTreeMap;

    use crate::http_server::HttpRequest;
    use crate::route_policies::RoutePolicies;

    fn request(path: &str, headers: &[(&str, &str)]) -> HttpRequest {
        HttpRequest {
            method: String::from("GET"),
            path: String::from(path),
            headers: headers.iter().map(|(k, v)| (String::from(*k), String::from(*v))).collect::<BTreeMap<_, _>>(),
            body: Vec::new(),
            is_http2: false,
        }
    }

    let policies = RoutePolicies::default();
    assert!(
        super::transport_request_budget_ms(&policies, &request("/api", &[])).is_some(),
        "ordinary requests keep the global budget"
    );
    assert!(
        super::transport_request_budget_ms(&policies, &request("/ws", &[("upgrade", "websocket")])).is_none(),
        "websocket upgrades are exempt at transport"
    );
    assert!(
        super::transport_request_budget_ms(&policies, &request("/events", &[("accept", "text/event-stream")])).is_none(),
        "SSE streams are exempt at transport"
    );
    let exempt = RoutePolicies { timeout_exempt_paths: vec![String::from("/long")], ..RoutePolicies::default() };
    assert!(
        super::transport_request_budget_ms(&exempt, &request("/long-poll", &[])).is_none(),
        "declared prefixes are exempt at transport"
    );
    assert!(
        super::transport_request_budget_ms(&exempt, &request("/short", &[])).is_some(),
        "non-declared paths keep the budget"
    );
}

#[tokio::test]
async fn dispatch_early_uses_custom_not_found_handler_only_when_registered() {
    let mut request = HttpRequest {
        method: String::from("GET"),
        path: String::from("/missing"),
        headers: BTreeMap::new(),
        body: Vec::new(),
        is_http2: false,
    };
    let invoker = DummyInvoker;
    let cancel = CancellationToken::new();
    let policies = fallback_policies();

    // Adapter-less mux: fallthrough to the invoker plane is preserved
    // even with handlers registered (matched invoker routes stay live).
    let empty_mux = ProtocolMux::new();
    let plain = super::dispatch_early(&empty_mux, &invoker, &mut request, &policies, &cancel, "127.0.0.1:9".parse().expect("peer"), None).await;
    assert!(plain.is_none(), "adapter-less fallthrough preserved: {plain:?}");

    let mut mux = ProtocolMux::new();
    mux.register_http(Box::new(ApiProbe));
    let custom = super::dispatch_early(&mux, &invoker, &mut request, &policies, &cancel, "127.0.0.1:9".parse().expect("peer"), None)
        .await
        .expect("dispatch outcome")
        .expect("custom reply");
    assert_eq!(custom.0, 404);
    assert_eq!(custom.1, b"custom-missing:/missing");

    let mut post = HttpRequest {
        method: String::from("POST"),
        path: String::from("/data"),
        headers: BTreeMap::new(),
        body: Vec::new(),
        is_http2: false,
    };
    let wrong_method = super::dispatch_early(&mux, &invoker, &mut post, &policies, &cancel, "127.0.0.1:9".parse().expect("peer"), None)
        .await
        .expect("dispatch outcome")
        .expect("custom 405 reply");
    assert_eq!(wrong_method.0, 405);
    assert!(String::from_utf8_lossy(&wrong_method.1).contains("GET"), "handler received Allow");
    assert!(
        wrong_method.2.get("allow").is_some_and(|value| value.contains("GET")),
        "Allow preserved: {:?}",
        wrong_method.2
    );

    let mut ok_req = HttpRequest {
        method: String::from("GET"),
        path: String::from("/data"),
        headers: BTreeMap::new(),
        body: Vec::new(),
        is_http2: false,
    };
    let ok = super::dispatch_early(&mux, &invoker, &mut ok_req, &policies, &cancel, "127.0.0.1:9".parse().expect("peer"), None)
        .await
        .expect("dispatch outcome")
        .expect("matched reply");
    assert_eq!(ok.0, 200, "matched route unaffected by fallbacks");
    assert_eq!(ok.1, b"ok");

}

#[tokio::test]
async fn dispatch_early_custom_405_covers_templated_routes_and_head() {
    let policies = fallback_policies();
    let invoker = DummyInvoker;
    let cancel = CancellationToken::new();

    for (label, templated_mux) in [
        (
            "brace",
            {
                let mut m = ProtocolMux::new();
                m.register_http(Box::new(BraceProbe));
                m
            },
        ),
        (
            "colon",
            {
                let mut m = ProtocolMux::new();
                m.register_http(Box::new(ColonProbe));
                m
            },
        ),
    ] {
        let mut post_templated = HttpRequest {
            method: String::from("POST"),
            path: String::from("/orders/42"),
            headers: BTreeMap::new(),
            body: Vec::new(),
            is_http2: false,
        };
        let resp = super::dispatch_early(&templated_mux, &invoker, &mut post_templated, &policies, &cancel, "127.0.0.1:9".parse().expect("peer"), None)
            .await
            .expect("outcome")
            .expect("custom 405 reply");
        assert_eq!(resp.0, 405, "{label}");
        let allow_body = String::from_utf8_lossy(&resp.1);
        assert!(allow_body.contains("GET") && allow_body.contains("HEAD"), "{label} allow: {allow_body}");
        assert!(
            resp.2.get("allow").is_some_and(|value| value.contains("GET") && value.contains("HEAD")),
            "{label} headers: {:?}",
            resp.2
        );
    }

    let mut mux = ProtocolMux::new();
    mux.register_http(Box::new(ApiProbe));
    let mut head = HttpRequest {
        method: String::from("HEAD"),
        path: String::from("/data"),
        headers: BTreeMap::new(),
        body: Vec::new(),
        is_http2: false,
    };
    let head_resp = super::dispatch_early(&mux, &invoker, &mut head, &policies, &cancel, "127.0.0.1:9".parse().expect("peer"), None)
        .await
        .expect("outcome")
        .expect("head reply");
    assert_eq!(head_resp.0, 200, "head fallback preserved, custom 405 not triggered");
}

#[test]
fn sanitize_rejection_leaves_no_headers_behind() {
    let peer: SocketAddr = "192.0.2.1:4321".parse().expect("peer");
    let policies = RoutePolicies::default();
    let mut request = HttpRequest {
        method: String::from("GET"),
        path: String::from("/orders"),
        headers: BTreeMap::from([
            (String::from("host"), String::from("api.example.test")),
            (String::from("x-forwarded-for"), String::from("198.51.100.9")),
            (String::from("x-note"), String::from("bad\u{202e}value")),
        ]),
        body: Vec::new(),
        is_http2: false,
    };
    let error = sanitize_inbound(&mut request, peer, &policies).expect_err("bidi value rejected");
    assert_eq!(error.code(), "SEC_BIDI_FORBIDDEN", "bidi code preserved");
    assert!(request.headers.is_empty(), "rejected request carries no headers downstream");
}

#[test]
fn sanitize_success_strips_spoofable_headers_only() {
    let peer: SocketAddr = "192.0.2.1:4321".parse().expect("peer");
    let policies = RoutePolicies::default();
    let mut request = HttpRequest {
        method: String::from("GET"),
        path: String::from("/orders"),
        headers: BTreeMap::from([
            (String::from("host"), String::from("api.example.test")),
            (String::from("x-forwarded-for"), String::from("198.51.100.9")),
            (String::from("x-request-id"), String::from("req-1")),
        ]),
        body: Vec::new(),
        is_http2: false,
    };
    sanitize_inbound(&mut request, peer, &policies).expect("clean request");
    assert_eq!(request.headers.len(), 2, "only the spoofable header is stripped");
    assert!(request.headers.contains_key("x-request-id"), "correlation header survives");
}

