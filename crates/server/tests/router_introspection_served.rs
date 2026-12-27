//! Served opaque-bearer introspection over a loopback endpoint with an `AuthRouter`.

#![cfg(all(feature = "resilience", feature = "auth"))]

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use orion_auth::{AuthRouter, CredentialSource};
use orion_client::{ClientTlsConfig, OutboundHttpClient};
use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, DomainError, OperationCall, OperationInvoker,
    OperationOutput,
};
use orion_runtime::{HookRegistry, LifecycleEvent};
use orion_server::{
    AppBuilder, BindAddress, Pipeline, RemoteOAuthIntrospector, RouterAuthHook, StartMode,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

#[derive(Debug)]
struct SubjectEcho;

impl OperationInvoker for SubjectEcho {
    fn invoke<'a>(&'a self, ctx: &'a CallContext, _call: OperationCall) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        let subject = ctx.principal().map_or_else(|| String::from("anonymous"), |p| String::from(p.subject()));
        Box::pin(async move { Ok(OperationOutput { status: 200, payload: subject.into_bytes(), metadata: BTreeMap::default() }) })
    }
}

fn loopback_client() -> Arc<OutboundHttpClient> {
    Arc::new(OutboundHttpClient::new(
        orion_security::SsrfPolicy {
            allow_plain_http: true,
            allow_loopback: true,
            allow_private_ips: true,
        },
        ClientTlsConfig::default(),
    ))
}

fn introspection_response(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn serve_queue(responses: Vec<Vec<u8>>) -> (u16, Arc<Mutex<Vec<String>>>, std::thread::JoinHandle<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&captured);
    let handle = std::thread::spawn(move || {
        for reply in responses {
            let (mut stream, _) = listener.accept().expect("accept");
            stream.set_read_timeout(Some(Duration::from_secs(2))).ok();
            let mut received = Vec::new();
            let mut chunk = [0_u8; 1024];
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(count) => received.extend_from_slice(&chunk[..count]),
                }
                if let Some(split) = received.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&received[..split]).to_lowercase();
                    let wanted = head
                        .split("content-length:")
                        .nth(1)
                        .and_then(|rest| rest.lines().next())
                        .and_then(|value| value.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if received.len() >= split + 4 + wanted {
                        break;
                    }
                }
            }
            sink.lock().expect("captured").push(String::from_utf8_lossy(&received).into_owned());
            let _ = stream.write_all(&reply);
        }
    });
    (port, captured, handle)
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

async fn send(addr: SocketAddr, token: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream
        .write_all(format!("GET /whoami HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n").as_bytes())
        .await
        .expect("write");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text.lines().next().and_then(|l| l.split_whitespace().nth(1)).and_then(|c| c.parse().ok()).expect("status");
    let body = text.split_once("\r\n\r\n").map_or(String::new(), |(_, b)| b.to_string());
    (status, body)
}

#[tokio::test]
async fn served_opaque_bearer_uses_introspection_and_fails_closed() {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let future = now + 3_600;
    let past = now.saturating_sub(10);
    let replies = vec![
        introspection_response(&format!(r#"{{"active":true,"sub":"opaque-user","exp":{future}}}"#)),
        introspection_response(r#"{"active":false}"#),
        introspection_response(&format!(r#"{{"active":true,"sub":"expired-user","exp":{past}}}"#)),
        introspection_response(&format!(r#"{{"active":true,"sub":"","exp":{future}}}"#)),
        introspection_response(&format!(r#"{{"active":true,"sub":"revoked-user","exp":{future}}}"#)),
        introspection_response(r#"{"active":false}"#),
    ];
    let (introspection_port, captured, introspection_server) = serve_queue(replies);
    let router = AuthRouter::new(vec![CredentialSource::Bearer]).with_introspector(Arc::new(
        RemoteOAuthIntrospector::new(
            loopback_client(),
            format!("http://127.0.0.1:{introspection_port}/introspect"),
            Some(String::from("Basic dGVzdDp0ZXN0")),
        ),
    ));
    let auth_factory = router.clone();
    let addr = ephemeral_addr();
    let (hooks, ready) = ready_hooks();
    let cancel = CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(SubjectEcho))
        .with_pipeline_factory(Arc::new(move || {
            Pipeline::new().with_auth(Box::new(RouterAuthHook::new(auth_factory.clone())))
        }))
        .with_hooks(hooks)
        .with_cancellation(cancel.clone())
        .build()
        .expect("build");
    let server = tokio::spawn(async move { app.run().await });
    wait_ready(&ready).await;

    let (status, body) = send(addr, "opaque-active").await;
    assert_eq!(status, 200, "active opaque token authenticates: {body}");
    assert_eq!(body, "opaque-user", "subject maps from introspection answer");

    let (status, _) = send(addr, "opaque-inactive").await;
    assert_eq!(status, 401, "inactive answer fails closed");
    let (status, _) = send(addr, "opaque-expired").await;
    assert_eq!(status, 401, "already-expired answer fails closed");
    let (status, _) = send(addr, "opaque-empty").await;
    assert_eq!(status, 401, "empty subject fails closed");

    let (status, body) = send(addr, "opaque-revoked").await;
    assert_eq!(status, 200, "revoked token active before revocation: {body}");
    let (status, _) = send(addr, "opaque-revoked").await;
    assert_eq!(status, 401, "revoked token denied after provider marks inactive");

    introspection_server.join().expect("introspection server");
    assert_eq!(captured.lock().expect("captured").len(), 6);
    let (status, _) = send(addr, "opaque-active").await;
    assert_eq!(status, 401, "transport failure fails closed without leaking detail");

    cancel.cancel();
    let _ = server.await;
}
