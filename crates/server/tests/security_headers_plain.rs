//! Served plain HTTP security headers omit HSTS unless explicitly opted in.

#![cfg(feature = "resilience")]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, DomainError, OperationCall, OperationInvoker,
    OperationOutput,
};
use orion_runtime::{HookRegistry, LifecycleEvent};
use orion_security::SecurityHeadersPolicy;
use orion_server::{AppBuilder, BindAddress, StartMode};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

#[derive(Debug)]
struct OkInvoker;

impl OperationInvoker for OkInvoker {
    fn invoke<'a>(&'a self, _ctx: &'a CallContext, _call: OperationCall) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async { Ok(OperationOutput { status: 200, payload: b"ok".to_vec(), metadata: BTreeMap::new() }) })
    }
}

fn ephemeral_addr() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0").expect("bind").local_addr().expect("addr")
}

fn ready_hooks() -> (Arc<HookRegistry>, Arc<AtomicBool>) {
    let flag = Arc::new(AtomicBool::new(false));
    let sink = Arc::clone(&flag);
    let mut reg = HookRegistry::new();
    reg.subscribe("ready", LifecycleEvent::ListenerReady, move |_| { sink.store(true, Ordering::Release); });
    (Arc::new(reg), flag)
}

async fn wait_ready(flag: &AtomicBool) {
    for _ in 0..200 {
        if flag.load(Ordering::Acquire) { return; }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("server did not emit ListenerReady");
}

async fn serve_policy(policy: SecurityHeadersPolicy) -> String {
    let addr = ephemeral_addr();
    let (hooks, ready) = ready_hooks();
    let cancel = CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(OkInvoker))
        .with_security_headers(policy)
        .with_hooks(hooks)
        .with_cancellation(cancel.clone())
        .build()
        .expect("build");
    let server = tokio::spawn(async move { app.run().await });
    wait_ready(&ready).await;
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.expect("write");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read");
    cancel.cancel();
    let _ = server.await;
    String::from_utf8_lossy(&raw).into_owned()
}

fn has_hsts(response: &str) -> bool {
    response
        .split("\r\n\r\n")
        .next()
        .unwrap_or(response)
        .lines()
        .skip(1)
        .any(|line| line.split_once(':').is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("strict-transport-security")))
}

#[tokio::test]
async fn plain_http_omits_hsts_by_default_and_honors_explicit_opt_in() {
    let default = serve_policy(SecurityHeadersPolicy::default()).await;
    assert!(default.starts_with("HTTP/1.1 200"), "{default}");
    assert!(!has_hsts(&default), "plain HTTP must not emit HSTS by default: {default}");
    assert!(default.to_ascii_lowercase().contains("x-content-type-options: nosniff"), "{default}");

    let opted_in = SecurityHeadersPolicy {
        hsts_on_plain: true,
        hsts_include_subdomains: false,
        ..SecurityHeadersPolicy::default()
    };
    let response = serve_policy(opted_in).await;
    assert!(has_hsts(&response), "explicit opt-in emits HSTS on plain: {response}");
    assert!(response.contains("Strict-Transport-Security: max-age=31536000") || response.to_ascii_lowercase().contains("strict-transport-security: max-age=31536000"), "{response}");
}

#[test]
fn tls_posture_still_supplements_annual_hsts() {
    let no_hsts = SecurityHeadersPolicy { hsts_max_age_secs: None, ..SecurityHeadersPolicy::default() };
    assert!(no_hsts
        .render_headers_for_transport(orion_security::TransportPosture::Tls)
        .iter()
        .any(|(name, value)| name == "Strict-Transport-Security" && value.contains("max-age=31536000")));
}
