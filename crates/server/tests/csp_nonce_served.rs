//! Served CSP nonce test: handler reads the pre-handler nonce and headers use it.

#![cfg(all(feature = "resilience", feature = "rest"))]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use orion_contracts::{CancellationToken, EntropySource, OperationOutput};
use orion_runtime::{HookRegistry, LifecycleEvent};
use orion_server::route_policies::{RoutePolicy, RouteTable};
use orion_server::{AppBuilder, BindAddress, Pipeline, RestRouterInvoker, StartMode};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

struct XorShift(u64);

impl EntropySource for XorShift {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for byte in dest {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *byte = u8::try_from(self.0 & 0xff).unwrap_or_default();
        }
    }
}

fn ephemeral_addr() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral")
        .local_addr()
        .expect("addr")
}

fn ready_hooks() -> (Arc<HookRegistry>, Arc<AtomicBool>) {
    let flag = Arc::new(AtomicBool::new(false));
    let sink = Arc::clone(&flag);
    let mut reg = HookRegistry::new();
    reg.subscribe("ready", LifecycleEvent::ListenerReady, move |_| {
        sink.store(true, Ordering::Release);
    });
    (Arc::new(reg), flag)
}

async fn wait_ready(flag: &AtomicBool) {
    for _ in 0..200 {
        if flag.load(Ordering::Acquire) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("server did not emit ListenerReady");
}

async fn get(addr: SocketAddr, path: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream
        .write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes())
        .await
        .expect("write");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read");
    String::from_utf8_lossy(&raw).into_owned()
}

fn header(response: &str, name: &str) -> Option<String> {
    let head = response.split("\r\n\r\n").next().unwrap_or(response);
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim().to_string())
    })
}

fn body(response: &str) -> &str {
    response.split_once("\r\n\r\n").map_or("", |(_, body)| body)
}

fn nonce_router() -> RestRouterInvoker {
    RestRouterInvoker::new().get("/page", |req| {
        Box::pin(async move {
            let nonce = req.csp_nonce().map_or_else(|| String::from("none"), |nonce| nonce.to_string());
            Ok(OperationOutput { status: 200, payload: nonce.into_bytes(), metadata: BTreeMap::new() })
        })
    })
}

fn table() -> RouteTable {
    RouteTable::new()
        .group(
            "page",
            RoutePolicy::new()
                .with_csp("default-src 'self'; script-src 'self'; script-src-elem 'self'")
                .with_csp_nonce(),
        )
        .route("/page", "page")
}

#[tokio::test]
async fn served_route_hands_distinct_pre_handler_nonces_to_handler_and_header() {
    let addr = ephemeral_addr();
    let route_table = table();
    let (hooks, ready) = ready_hooks();
    let cancel = CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(nonce_router()))
        .with_pipeline_factory(Arc::new(move || Pipeline::new().with_route_table(route_table.clone())))
        .with_csp_nonce_entropy(Box::new(XorShift(0x9e37_79b9_7f4a_7c15)))
        .with_hooks(hooks)
        .with_cancellation(cancel.clone())
        .build()
        .expect("build");
    let server = tokio::spawn(async move { app.run().await });
    wait_ready(&ready).await;

    let first = get(addr, "/page").await;
    let second = get(addr, "/page").await;
    assert!(first.starts_with("HTTP/1.1 200"), "{first}");
    let first_nonce = body(&first).trim().to_string();
    let second_nonce = body(&second).trim().to_string();
    assert_eq!(first_nonce.len(), 22, "handler received base64url nonce: {first_nonce}");
    assert_ne!(first_nonce, second_nonce, "shared entropy yields distinct per-request nonces");
    let first_csp = header(&first, "content-security-policy").expect("csp header");
    let second_csp = header(&second, "content-security-policy").expect("csp header");
    assert!(first_csp.contains(&format!("'nonce-{first_nonce}'")), "{first_csp}");
    assert!(second_csp.contains(&format!("'nonce-{second_nonce}'")), "{second_csp}");
    assert_eq!(first_csp.matches("'nonce-").count(), 1, "single script-src directive gets one nonce: {first_csp}");
    assert!(first_csp.contains("script-src-elem 'self'"), "adjacent directive untouched: {first_csp}");

    cancel.cancel();
    let _ = server.await;
}

#[tokio::test]
async fn served_route_without_entropy_keeps_static_csp() {
    let addr = ephemeral_addr();
    let route_table = table();
    let (hooks, ready) = ready_hooks();
    let cancel = CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(nonce_router()))
        .with_pipeline_factory(Arc::new(move || Pipeline::new().with_route_table(route_table.clone())))
        .with_hooks(hooks)
        .with_cancellation(cancel.clone())
        .build()
        .expect("build");
    let server = tokio::spawn(async move { app.run().await });
    wait_ready(&ready).await;

    let response = get(addr, "/page").await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert_eq!(body(&response).trim(), "none", "handler sees no nonce without entropy");
    let csp = header(&response, "content-security-policy").expect("csp header");
    assert_eq!(csp, "default-src 'self'; script-src 'self'; script-src-elem 'self'");
    assert!(!csp.contains("nonce-"));

    cancel.cancel();
    let _ = server.await;
}

#[tokio::test]
async fn global_and_route_csp_emit_exactly_one_case_insensitive_header() {
    let addr = ephemeral_addr();
    let route_table = table();
    let (hooks, ready) = ready_hooks();
    let cancel = CancellationToken::new();
    let global = orion_security::SecurityHeadersPolicy {
        csp: Some(String::from("default-src none")),
        ..orion_security::SecurityHeadersPolicy::default()
    };
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(nonce_router()))
        .with_pipeline_factory(Arc::new(move || Pipeline::new().with_route_table(route_table.clone())))
        .with_security_headers(global)
        .with_csp_nonce_entropy(Box::new(XorShift(0x9e37_79b9_7f4a_7c15)))
        .with_hooks(hooks)
        .with_cancellation(cancel.clone())
        .build()
        .expect("build");
    let server = tokio::spawn(async move { app.run().await });
    wait_ready(&ready).await;
    let response = get(addr, "/page").await;
    cancel.cancel();
    let _ = server.await;

    let header_block = response.split("\r\n\r\n").next().unwrap_or("");
    let csp_lines: Vec<&str> = header_block
        .lines()
        .filter(|line| line.split_once(':').is_some_and(|(name, _)| name.eq_ignore_ascii_case("content-security-policy")))
        .collect();
    assert_eq!(csp_lines.len(), 1, "exactly one CSP header reaches the wire: {header_block}");
    assert!(csp_lines[0].contains("'nonce-"), "route nonce survives merge: {}", csp_lines[0]);
}
