#![cfg(feature = "resilience")]
#![allow(missing_docs, reason = "integration test")]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind,
    OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency,
    TenantScope, Uuid,
};
use orion_server::{AppBuilder, BindAddress, IdempotencyConfig, IdempotencyInvoker};
use orion_runtime::InMemoryIdempotencyStore;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

struct CountingInvoker {
    hits: Arc<AtomicUsize>,
}

impl OperationInvoker for CountingInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            let count = self.hits.fetch_add(1, Ordering::SeqCst) + 1;
            let body = format!("{{\"count\":{count},\"len\":{}}}", call.payload.len());
            Ok(OperationOutput {
                status: 201,
                payload: body.into_bytes(),
                metadata: BTreeMap::from([(
                    String::from("content-type"),
                    String::from("application/json"),
                )]),
            })
        })
    }
}

async fn send_raw(addr: std::net::SocketAddr, req: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(req).await.expect("write");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read");
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test]
async fn post_replay_executes_once_and_rejects_payload_mismatch() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    drop(listener);

    let hits = Arc::new(AtomicUsize::new(0));
    let invoker = Arc::new(IdempotencyInvoker::new(
        CountingInvoker { hits: Arc::clone(&hits) },
        InMemoryIdempotencyStore::new(),
        IdempotencyConfig::new().with_ttl_ms(30_000),
    ));
    let cancel = CancellationToken::new();
    let app = AppBuilder::new()
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(invoker)
        .with_cancellation(cancel.clone())
        .build()
        .expect("build app");
    let server = tokio::spawn(async move { app.run().await });
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;

    let first_req = b"POST /orders HTTP/1.1\r\nhost: localhost\r\nidempotency-key: ord-1\r\ncontent-length: 12\r\nconnection: close\r\n\r\n{\"sku\":\"A1\"}";
    let first = send_raw(addr, first_req).await;
    assert!(first.contains("HTTP/1.1 201 Created"), "{first}");
    assert!(first.contains("{\"count\":1,\"len\":12}"), "{first}");

    let replay = send_raw(addr, first_req).await;
    assert!(replay.contains("HTTP/1.1 201 Created"), "{replay}");
    assert!(replay.contains("{\"count\":1,\"len\":12}"), "{replay}");
    assert!(replay.to_ascii_lowercase().contains("x-idempotent-replayed: true"), "{replay}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let mismatch_req = b"POST /orders HTTP/1.1\r\nhost: localhost\r\nidempotency-key: ord-1\r\ncontent-length: 12\r\nconnection: close\r\n\r\n{\"sku\":\"B2\"}";
    let mismatch = send_raw(addr, mismatch_req).await;
    assert!(mismatch.contains("HTTP/1.1 409 Conflict"), "{mismatch}");
    assert!(mismatch.contains("IDEMPOTENCY_PAYLOAD_MISMATCH"), "{mismatch}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let get_req = b"GET /orders HTTP/1.1\r\nhost: localhost\r\nidempotency-key: ord-1\r\nconnection: close\r\n\r\n";
    let get_resp = send_raw(addr, get_req).await;
    assert!(get_resp.contains("HTTP/1.1 201 Created"), "{get_resp}");
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    cancel.cancel();
    let _ = server.await;
}

#[tokio::test]
async fn require_key_rejects_missing_header_with_invalid_input() {
    let hits = Arc::new(AtomicUsize::new(0));
    let invoker = IdempotencyInvoker::new(
        CountingInvoker { hits: Arc::clone(&hits) },
        InMemoryIdempotencyStore::new(),
        IdempotencyConfig::new().require_key(),
    );
    let ctx = CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([1; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Public,
    );
    let err = invoker
        .invoke(
            &ctx,
            OperationCall {
                operation: String::from("POST /payments"),
                payload: b"{}".to_vec(),
                metadata: BTreeMap::new(),
            },
        )
        .await
        .expect_err("missing key must fail");
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    assert_eq!(err.code(), "IDEMPOTENCY_KEY_REQUIRED");
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn concurrent_requests_with_same_key_execute_handler_once() {
    let hits = Arc::new(AtomicUsize::new(0));
    let invoker = Arc::new(IdempotencyInvoker::new(
        CountingInvoker { hits: Arc::clone(&hits) },
        InMemoryIdempotencyStore::new(),
        IdempotencyConfig::new().with_ttl_ms(30_000),
    ));
    let barrier = Arc::new(tokio::sync::Barrier::new(5));
    let mut handles = Vec::new();
    for _ in 0..5 {
        let inv = Arc::clone(&invoker);
        let b = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            let ctx = CallContext::new(
                TenantScope::Global,
                CorrelationId::new(Uuid::from_bytes([2; 16])),
                CancellationToken::new(),
                ReadConsistency::Primary,
                ProjectionRole::Public,
            );
            b.wait().await;
            inv.invoke(
                &ctx,
                OperationCall {
                    operation: String::from("POST /tickets"),
                    payload: b"{\"qty\":1}".to_vec(),
                    metadata: BTreeMap::from([(
                        String::from("http.header.idempotency-key"),
                        String::from("race-1"),
                    )]),
                },
            )
            .await
        }));
    }
    let mut ok_count = 0usize;
    let mut conflict_count = 0usize;
    for handle in handles {
        match handle.await.expect("join") {
            Ok(out) => {
                assert_eq!(out.status, 201);
                ok_count += 1;
            }
            Err(err) => {
                assert_eq!(err.kind(), ErrorKind::Conflict);
                conflict_count += 1;
            }
        }
    }
    assert!(ok_count >= 1);
    assert_eq!(ok_count + conflict_count, 5);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[derive(Debug)]
struct FailThenOk {
    hits: Arc<AtomicUsize>,
}

impl OperationInvoker for FailThenOk {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            let count = self.hits.fetch_add(1, Ordering::SeqCst) + 1;
            if count == 1 {
                return Err(DomainError::new(
                    ErrorKind::Internal,
                    "BOOM",
                    "first attempt fails",
                ));
            }
            Ok(OperationOutput {
                status: 200,
                payload: b"recovered".to_vec(),
                metadata: BTreeMap::new(),
            })
        })
    }
}

fn invoke_ctx() -> CallContext {
    CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([3; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Public,
    )
}

fn keyed_call(operation: &str, key: &str) -> OperationCall {
    OperationCall {
        operation: String::from(operation),
        payload: b"{}".to_vec(),
        metadata: BTreeMap::from([(
            String::from("http.header.idempotency-key"),
            String::from(key),
        )]),
    }
}

#[tokio::test]
async fn handler_error_releases_claim_so_retry_reexecutes() {
    let hits = Arc::new(AtomicUsize::new(0));
    let invoker = IdempotencyInvoker::new(
        FailThenOk { hits: Arc::clone(&hits) },
        InMemoryIdempotencyStore::new(),
        IdempotencyConfig::new().with_ttl_ms(30_000),
    );
    let ctx = invoke_ctx();
    let first = invoker.invoke(&ctx, keyed_call("POST /orders", "retry-1")).await;
    assert!(first.is_err(), "first attempt surfaces the handler error");
    let second = invoker
        .invoke(&ctx, keyed_call("POST /orders", "retry-1"))
        .await
        .expect("retry re-executes after release");
    assert_eq!(second.payload, b"recovered");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn delete_with_key_participates_and_replays() {
    let hits = Arc::new(AtomicUsize::new(0));
    let invoker = IdempotencyInvoker::new(
        CountingInvoker { hits: Arc::clone(&hits) },
        InMemoryIdempotencyStore::new(),
        IdempotencyConfig::new().with_ttl_ms(30_000),
    );
    let ctx = invoke_ctx();
    let first = invoker.invoke(&ctx, keyed_call("DELETE /orders/1", "del-1")).await.expect("first");
    let second = invoker.invoke(&ctx, keyed_call("DELETE /orders/1", "del-1")).await.expect("replay");
    assert_eq!(first.payload, second.payload);
    assert_eq!(second.metadata.get("x-idempotent-replayed").map(String::as_str), Some("true"));
    assert_eq!(hits.load(Ordering::SeqCst), 1, "DELETE participates like other unsafe methods");
}
