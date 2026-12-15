#![cfg(all(feature = "resilience", feature = "toml-config", feature = "rest"))]
#![allow(missing_docs, reason = "integration test")]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use orion_contracts::{CancellationToken, OperationOutput};
use orion_facade::config_reload::{FlagGateGuard, OperationalConfig};
use orion_facade::{
    PressureShedderGate, AppBuilder, BindAddress, KubeProbeState, RestRouterInvoker, StartMode,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

fn text_ok(body: &'static [u8]) -> OperationOutput {
    OperationOutput {
        status: 200,
        payload: body.to_vec(),
        metadata: std::collections::BTreeMap::from([(
            String::from("content-type"),
            String::from("text/plain"),
        )]),
    }
}

fn router() -> RestRouterInvoker {
    RestRouterInvoker::new()
        .get("/fast", |_req| Box::pin(async { Ok(text_ok(b"fast")) }))
        .get("/slow", |_req| {
            Box::pin(async {
                tokio::time::sleep(Duration::from_millis(120)).await;
                Ok(text_ok(b"slow"))
            })
        })
}

fn free_addr() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind probe");
    listener.local_addr().expect("addr")
}

async fn get(addr: SocketAddr, path: &str) -> (u16, String) {
    let mut last_err = None;
    for _ in 0..100 {
        match TcpStream::connect(addr).await {
            Ok(mut stream) => {
                let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
                stream.write_all(req.as_bytes()).await.expect("write request");
                let mut buf = Vec::new();
                stream.read_to_end(&mut buf).await.expect("read response");
                let text = String::from_utf8_lossy(&buf).into_owned();
                let status = text
                    .split_whitespace()
                    .nth(1)
                    .and_then(|code| code.parse().ok())
                    .unwrap_or(0);
                return (status, text);
            }
            Err(err) => {
                last_err = Some(err);
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
    panic!("connect failed: {last_err:?}");
}

async fn wait_status(addr: SocketAddr, path: &str, want: u16) -> (u16, String) {
    let mut last = (0, String::new());
    for _ in 0..150 {
        last = get(addr, path).await;
        if last.0 == want {
            return last;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("path {path} never reached status {want}; last {}", last.0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kube_probes_serve_lifecycle_and_drain_on_cancel() {
    let probes = Arc::new(KubeProbeState::new());
    let cancel = CancellationToken::new();
    let addr = free_addr();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(router()))
        .with_cancellation(cancel.clone())
        .with_kube_probes(Arc::clone(&probes))
        .build()
        .expect("build app");
    let task = tokio::spawn(async move { app.run().await });

    assert_eq!(wait_status(addr, "/startupz", 200).await.0, 200);
    assert_eq!(get(addr, "/livez").await.0, 200);
    assert_eq!(get(addr, "/healthz").await.0, 200);
    assert_eq!(get(addr, "/readyz").await.0, 200);

    cancel.cancel();
    let _ = task.await;
    assert_eq!(probes.ready_response().status, 503, "drain flips readiness on shutdown");
    assert_eq!(probes.startup_response().status, 200, "startup stays completed after drain");
    assert_eq!(probes.live_response().status, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pressure_load_shedder_rejects_burst_with_503() {
    let gate = Arc::new(PressureShedderGate::new(900, Arc::new(|| 950)));
    let cancel = CancellationToken::new();
    let addr = free_addr();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(router()))
        .with_cancellation(cancel.clone())
        .with_pressure_shedder(gate)
        .build()
        .expect("build app");
    let task = tokio::spawn(async move { app.run().await });

    assert_eq!(wait_status(addr, "/fast", 200).await.0, 200);
    for _ in 0..20 {
        assert_eq!(get(addr, "/fast").await.0, 200, "seed requests pass");
    }
    let mut handles = Vec::new();
    for _ in 0..40 {
        handles.push(tokio::spawn(async move { get(addr, "/slow").await }));
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let mut shed = 0;
    let mut passed = 0;
    for handle in handles {
        let (status, body) = handle.await.expect("burst request");
        if status == 503 {
            shed += 1;
            assert!(body.contains("\"status\":503"), "shed body must carry the 503 problem: {body}");
        } else if status == 200 {
            passed += 1;
        }
    }
    assert!(shed > 0, "hot CPU burst above capacity must shed at least once");
    assert!(passed > 0, "some burst requests still pass");

    cancel.cancel();
    let _ = task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_config_updates_flag_gate_live() {
    let gate = Arc::new(FlagGateGuard::new(OperationalConfig::default()));
    let initial = OperationalConfig::default().with_disabled_features(vec![String::from("beta")]);
    let center = Arc::new(orion_runtime::LiveConfig::new(initial));
    assert!(gate.is_enabled("beta"), "feature starts enabled");

    let cancel = CancellationToken::new();
    let addr = free_addr();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(router()))
        .with_cancellation(cancel.clone())
        .with_config_handle(Arc::clone(&center), Arc::clone(&gate))
        .build()
        .expect("build app");
    let task = tokio::spawn(async move { app.run().await });

    let mut disabled = false;
    for _ in 0..100 {
        if !gate.is_enabled("beta") {
            disabled = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(disabled, "initial center snapshot must disable the feature after run starts");

    center.apply_update(OperationalConfig::default()).expect("apply update");
    assert!(gate.is_enabled("beta"), "listener reapplies the enabled config");

    cancel.cancel();
    let _ = task.await;
}

#[test]
fn rotating_file_log_builder_creates_sink_and_rejects_bad_dir() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("orion-rotlog-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create log dir");

    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(free_addr()))
        .with_invoker(Arc::new(router()))
        .with_rotating_file_log(&dir, 1024, 2)
        .expect("build with rotating log");
    drop(app);
    assert!(dir.join("app.log").exists(), "sink file must be created at build");

    let file_as_dir = dir.join("a-file");
    std::fs::write(&file_as_dir, b"x").expect("write file");
    let rejected = AppBuilder::new().with_rotating_file_log(&file_as_dir, 1024, 2);
    assert!(rejected.is_err(), "a file as log directory must be rejected");

    let _ = std::fs::remove_dir_all(&dir);
}


#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gzip_request_body_is_decompressed_in_ingress() {
    use orion_facade::RestRouterInvoker;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpStream;

    let router = RestRouterInvoker::new().post("/echo", |req| {
        Box::pin(async move {
            Ok(OperationOutput {
                status: 200,
                payload: req.body.to_vec(),
                metadata: std::collections::BTreeMap::new(),
            })
        })
    });
    let cancel = CancellationToken::new();
    let addr = free_addr();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(router))
        .with_cancellation(cancel.clone())
        .build()
        .expect("build app");
    let task = tokio::spawn(async move { app.run().await });
    assert_eq!(wait_status(addr, "/echo", 405).await.0, 405, "server is up (POST-only route)");

    let compressed = orion_codec::gzip_compress(b"hello-orion");
    let mut last_err = None;
    let mut response = String::new();
    for _ in 0..50 {
        match TcpStream::connect(addr).await {
            Ok(mut stream) => {
                let mut req = format!(
                    "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    compressed.len()
                )
                .into_bytes();
                req.extend_from_slice(&compressed);
                stream.write_all(&req).await.expect("write gzip request");
                let mut buf = Vec::new();
                stream.read_to_end(&mut buf).await.expect("read response");
                response = String::from_utf8_lossy(&buf).into_owned();
                break;
            }
            Err(err) => {
                last_err = Some(err);
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
    assert!(!response.is_empty(), "response must arrive: {last_err:?}");
    assert!(response.starts_with("HTTP/1.1 200"), "gzip echo must succeed: {response}");
    assert!(response.contains("hello-orion"), "handler must see decompressed body: {response}");
    cancel.cancel();
    let _ = task.await;
}
