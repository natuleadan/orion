//! `BindAddress::Unix` serves the real HTTP pipeline over a UDS listener.

#[cfg(all(feature = "uds", unix))]
use std::collections::BTreeMap;
#[cfg(all(feature = "uds", unix))]
use std::sync::Arc;

#[cfg(all(feature = "uds", unix))]
use orion_contracts::{
    BoxFuture, CallContext, DomainError, OperationCall, OperationInvoker, OperationOutput,
};
#[cfg(all(feature = "uds", unix))]
use orion_facade::{AppBuilder, BindAddress, StartMode};

#[cfg(all(feature = "uds", unix))]
#[derive(Debug)]
struct EchoInvoker;

#[cfg(all(feature = "uds", unix))]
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

#[cfg(all(feature = "uds", unix))]
#[test]
fn unix_listener_serves_a_real_http_request() {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let path = std::env::temp_dir().join(format!("orion-uds-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let cancellation = orion_contracts::CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Unix(path.clone()))
        .with_invoker(Arc::new(EchoInvoker))
        .with_cancellation(cancellation.clone())
        .build()
        .expect("build");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let outcome = runtime.block_on(async {
        let server = tokio::spawn(async move { app.run().await });
        for _ in 0..40 {
            if path.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let mode = std::fs::metadata(&path).expect("socket metadata").permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "unix socket must be private");
        let mut stream = tokio::net::UnixStream::connect(&path)
            .await
            .expect("connect uds");
        stream
            .write_all(b"GET /_ready HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .expect("write");
        let mut response = vec![0_u8; 2048];
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            stream.read(&mut response),
        )
        .await
        .expect("read timeout")
        .expect("read");
        cancellation.cancel();
        let outcome = server.await.expect("join");
        (outcome, String::from_utf8_lossy(&response[..read]).into_owned())
    });
    assert!(outcome.0.is_ok(), "server failed: {:?}", outcome.0);
    assert!(outcome.1.contains("200"), "unexpected response: {}", outcome.1);
    let _ = std::fs::remove_file(&path);
}

#[cfg(all(feature = "uds", unix))]
#[test]
fn unix_listener_denies_peers_outside_the_allowlist() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let path = std::env::temp_dir().join(format!("orion-uds-deny-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let cancellation = orion_contracts::CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Unix(path.clone()))
        .with_invoker(Arc::new(EchoInvoker))
        .with_uds_peer_policy(orion_facade::UdsPeerPolicy::new([u32::MAX], [u32::MAX]))
        .with_cancellation(cancellation.clone())
        .build()
        .expect("build");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let response = runtime.block_on(async {
        let server = tokio::spawn(async move { app.run().await });
        for _ in 0..40 {
            if path.exists() { break; }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let mut stream = tokio::net::UnixStream::connect(&path).await.expect("connect");
        stream.write_all(b"GET /_ready HTTP/1.1\r\nHost: localhost\r\n\r\n").await.expect("write");
        let mut buf = vec![0_u8; 2048];
        let read = tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut buf))
            .await.expect("timeout").expect("read");
        cancellation.cancel();
        let _ = server.await;
        String::from_utf8_lossy(&buf[..read]).into_owned()
    });
    assert!(response.contains("401") || response.contains("403"), "unexpected: {response}");
    let _ = std::fs::remove_file(&path);
}
