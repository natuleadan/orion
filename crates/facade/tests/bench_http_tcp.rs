//! Real TCP loopback HTTP/1.1 keep-alive throughput benchmark for `orion-facade`.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use orion_contracts::{CancellationToken, OperationOutput};
use orion_facade::{AppBuilder, BindAddress, RestRouterInvoker, StartMode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn text_ok(body: &'static [u8]) -> OperationOutput {
    OperationOutput {
        status: 200,
        payload: body.to_vec(),
        metadata: BTreeMap::from([(String::from("content-type"), String::from("text/plain"))]),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 10)]
#[ignore = "throughput benchmark run explicitly in release mode"]
#[expect(clippy::cast_precision_loss, reason = "benchmark request counters fit the f64 mantissa")]
#[expect(clippy::cast_possible_truncation, reason = "rounded RPS value fits u64")]
#[expect(clippy::cast_sign_loss, reason = "the RPS ratio is non-negative")]
#[expect(clippy::as_conversions, reason = "benchmark counter conversions")]
async fn tcp_loopback_keepalive_rps_benchmark() {
    let probe = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = probe.local_addr().expect("addr");
    drop(probe);

    let router = RestRouterInvoker::new()
        .get("/healthz", |_req| Box::pin(async { Ok(text_ok(b"OK")) }))
        .get("/startupz", |_req| Box::pin(async { Ok(text_ok(b"OK")) }))
        .get("/readyz", |_req| Box::pin(async { Ok(text_ok(b"OK")) }))
        .get("/livez", |_req| Box::pin(async { Ok(text_ok(b"OK")) }))
        .get("/api/ping", |_req| Box::pin(async { Ok(text_ok(b"pong")) }));

    let cancel = CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(router))
        .with_cancellation(cancel.clone())
        .build()
        .expect("build app");

    let server_task = tokio::spawn(async move { app.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let total = Arc::new(AtomicU64::new(0));
    let conns = Arc::new(AtomicU64::new(0));
    let deadline = Instant::now() + Duration::from_secs(2);
    let start = Instant::now();

    let mut clients = Vec::with_capacity(32);
    for _ in 0..32 {
        let count = Arc::clone(&total);
        let conn_count = Arc::clone(&conns);
        clients.push(tokio::spawn(async move {
            let req = b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n";
            let mut buf = [0_u8; 1024];
            while Instant::now() < deadline {
                let Ok(mut stream) = TcpStream::connect(addr).await else {
                    continue;
                };
                let _ = stream.set_nodelay(true);
                conn_count.fetch_add(1, Ordering::Relaxed);
                while Instant::now() < deadline {
                    if stream.write_all(req).await.is_err() {
                        break;
                    }
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    count.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }

    for c in clients {
        let _ = c.await;
    }

    let elapsed = start.elapsed();
    let reqs = total.load(Ordering::Acquire);
    let opened = conns.load(Ordering::Acquire);
    let rps = (reqs as f64 / elapsed.as_secs_f64()).round() as u64;
    println!(
        "ORION_TCP_KEEPALIVE_RPS={rps} total_requests={reqs} connections={opened} elapsed_ms={}",
        elapsed.as_millis()
    );
    assert!(reqs > 1_000, "expected >1k requests in 2s, got {reqs}");

    cancel.cancel();
    let _ = server_task.await;
}
