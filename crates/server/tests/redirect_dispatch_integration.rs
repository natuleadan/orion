//! Wire-level validation of declarative redirects and method-aware dispatch.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use orion_contracts::{
    BoxFuture, CancellationToken, CallContext, DomainError, OperationCall, OperationInvoker,
    OperationOutput,
};
use orion_server::http_server::serve_http_with_drain_ms;
use orion_server::pipeline::Pipeline;
use orion_mux::{HttpAdapterResponse, HttpProtocolAdapter, MatchPriority, ProtocolMux}; use orion_server::RoutePolicies;
use orion_transport_rest::redirect::{RedirectStatus, RedirectTable};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug)]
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
                metadata: BTreeMap::new(),
            })
        })
    }
}

#[derive(Debug)]
struct GetOnlyHealth;

impl HttpProtocolAdapter for GetOnlyHealth {
    fn name(&self) -> &'static str {
        "get-only-health"
    }

    fn matches_http(&self, method: &str, path: &str, _upgrade: Option<&str>) -> MatchPriority {
        if method == "GET" && path == "/health" {
            MatchPriority::Dedicated
        } else {
            MatchPriority::NoMatch
        }
    }

    fn routes_metadata(&self) -> &'static [(&'static str, &'static str)] {
        &[("GET", "/health")]
    }

    fn handle_http(
        &self,
        method: &str,
        path: &str,
        _body: &[u8],
        _headers: &BTreeMap<String, String>,
        _invoker: Option<&dyn OperationInvoker>,
    ) -> Option<Result<HttpAdapterResponse, DomainError>> {
        if method == "GET" && path == "/health" {
            Some(Ok(HttpAdapterResponse {
                status: 200,
                body: b"ok".to_vec(),
                headers: BTreeMap::new(),
            }))
        } else {
            None
        }
    }
}

async fn spawn_listener(policies: RoutePolicies) -> (SocketAddr, CancellationToken) {
    let probe = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = probe.local_addr().expect("addr");
    drop(probe);
    let mut mux = ProtocolMux::new();
    mux.register_http(Box::new(GetOnlyHealth));
    let token = CancellationToken::new();
    let service = serve_http_with_drain_ms(
        addr,
        Arc::new(mux),
        Arc::new(EchoInvoker),
        Arc::new(Pipeline::new),
        None,
        policies,
        token.clone(),
        None,
        0,
    );
    tokio::spawn(async move {
        let _ = service.await;
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    (addr, token)
}

async fn raw_request(addr: SocketAddr, head: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(head.as_bytes()).await.expect("write");
    let mut buffer = [0_u8; 4_096];
    let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buffer))
        .await
        .expect("no hang")
        .expect("read");
    String::from_utf8_lossy(&buffer[..read]).into_owned()
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

#[test]
fn redirect_table_is_applied_on_the_real_listener() {
    runtime().block_on(async {
        let mut table = RedirectTable::new();
        table
            .insert("/old", RedirectStatus::MovedPermanently, "/new")
            .expect("301 rule");
        table
            .insert("/found", RedirectStatus::TemporaryRedirect, "/target")
            .expect("307 rule");
        table
            .insert("/gone", RedirectStatus::PermanentRedirect, "/stable")
            .expect("308 rule");
        let (addr, token) = spawn_listener(RoutePolicies::new().with_redirects(table)).await;

        let moved = raw_request(addr, "GET /old HTTP/1.1\r\nHost: api.example.test\r\nConnection: close\r\n\r\n").await;
        assert!(moved.starts_with("HTTP/1.1 301"), "301 reply: {moved}");
        assert!(moved.contains("Location: /new"), "301 target: {moved}");

        let found = raw_request(addr, "GET /found HTTP/1.1\r\nHost: api.example.test\r\nConnection: close\r\n\r\n").await;
        assert!(found.starts_with("HTTP/1.1 307"), "307 reply: {found}");
        assert!(found.contains("Location: /target"), "307 target: {found}");

        let permanent = raw_request(addr, "GET /gone HTTP/1.1\r\nHost: api.example.test\r\nConnection: close\r\n\r\n").await;
        assert!(permanent.starts_with("HTTP/1.1 308"), "308 reply: {permanent}");
        assert!(permanent.contains("Location: /stable"), "308 target: {permanent}");

        let unmatched = raw_request(addr, "GET /health HTTP/1.1\r\nHost: api.example.test\r\nConnection: close\r\n\r\n").await;
        assert!(unmatched.starts_with("HTTP/1.1 200"), "mapped route: {unmatched}");
        token.cancel();
    });
}

#[test]
fn head_fallback_and_method_not_allowed_flow_through_the_wire() {
    runtime().block_on(async {
        let (addr, token) = spawn_listener(RoutePolicies::new()).await;

        let head = raw_request(addr, "HEAD /health HTTP/1.1\r\nHost: api.example.test\r\nConnection: close\r\n\r\n").await;
        assert!(head.starts_with("HTTP/1.1 200"), "HEAD fallback status: {head}");
        assert!(!head.contains("ok"), "HEAD body stays empty: {head}");

        let post = raw_request(
            addr,
            "POST /health HTTP/1.1\r\nHost: api.example.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(post.starts_with("HTTP/1.1 405"), "disallowed method: {post}");
        assert!(post.contains("Allow: GET, HEAD"), "canonical Allow: {post}");
        token.cancel();
    });
}

#[test]
fn get_only_redirect_rule_does_not_redirect_post_on_the_wire() {
    runtime().block_on(async {
        let mut table = RedirectTable::new();
        table
            .insert_rule("/legacy", RedirectStatus::TemporaryRedirect, "/target", &["GET"], orion_transport_rest::redirect::RedirectQueryPolicy::Drop)
            .expect("GET-only rule");
        let (addr, token) = spawn_listener(RoutePolicies::new().with_redirects(table)).await;

        let get = raw_request(addr, "GET /legacy HTTP/1.1\r\nHost: api.example.test\r\nConnection: close\r\n\r\n").await;
        assert!(get.starts_with("HTTP/1.1 307"), "GET redirects: {get}");
        assert!(get.contains("Location: /target"), "GET target: {get}");

        let post = raw_request(
            addr,
            "POST /legacy HTTP/1.1\r\nHost: api.example.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(!post.contains("Location: /target"), "POST must not take the GET-only redirect: {post}");
        token.cancel();
    });
}
