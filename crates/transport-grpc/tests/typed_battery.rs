//! Deterministic typed-service battery over the registry transport:
//! conservation under concurrency, idempotency dedup, metadata auth,
//! interceptor dependence, unknown-field tolerance, and a wire-frame
//! smoke round-trip through the real frame codec.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind,
    OperationCall, OutboundGrpcPort, ProjectionRole, ReadConsistency, TenantScope, Uuid,
};
use orion_transport_grpc::{
    GrpcCompression, GrpcInterceptor, GrpcInterceptorChain, GrpcService, GrpcStatus,
    RegistryTransport, TypedGrpcClient, TypedGrpcRegistry, decode_grpc_frame, encode_grpc_frame,
};

/// Consumer interceptor stamping `x-trace-id` from the caller's
/// `traceparent` — the service requires the stamped entry.
#[derive(Debug)]
struct StampTrace;

impl GrpcInterceptor for StampTrace {
    fn on_metadata(
        &self,
        _method: &str,
        metadata: &mut BTreeMap<String, String>,
    ) -> Result<(), GrpcStatus> {
        if let Some(traceparent) = metadata.get("traceparent") {
            metadata.insert(String::from("x-trace-id"), traceparent.clone());
        }
        Ok(())
    }
}

static STAMP: StampTrace = StampTrace;
static STAMP_CHAIN: GrpcInterceptorChain<'static> = GrpcInterceptorChain::new(&[&STAMP]);
static EMPTY_CHAIN: GrpcInterceptorChain<'static> = GrpcInterceptorChain::new(&[]);

#[derive(Debug, Default)]
struct BankState {
    accounts: BTreeMap<String, i64>,
    processed: BTreeMap<String, Vec<u8>>,
}

#[derive(Debug, Default)]
struct Bank {
    state: Arc<Mutex<BankState>>,
}

const AUTH: &str = "Bearer good";

fn require_auth(metadata: &BTreeMap<String, String>) -> Result<(), GrpcStatus> {
    if metadata.get("authorization").map(String::as_str) == Some(AUTH) {
        Ok(())
    } else {
        Err(GrpcStatus::Unauthenticated)
    }
}

fn require_trace(metadata: &BTreeMap<String, String>) -> Result<(), GrpcStatus> {
    // The default interceptor chain stamps `x-trace-id` from the
    // caller's traceparent; without the chain this is absent.
    if metadata.contains_key("x-trace-id") {
        Ok(())
    } else {
        Err(GrpcStatus::FailedPrecondition)
    }
}

impl GrpcService for Bank {
    const SERVICE_NAME: &'static str = "orion.v1.Bank";

    fn methods(&self) -> &'static [&'static str] {
        &["Transfer", "Balance"]
    }

    fn handle(
        &self,
        method: &str,
        payload: &[u8],
        metadata: &BTreeMap<String, String>,
    ) -> Result<Vec<u8>, GrpcStatus> {
        require_auth(metadata)?;
        require_trace(metadata)?;
        match method {
            "Transfer" => self.transfer(payload, metadata),
            "Balance" => self.balance(payload),
            _ => Err(GrpcStatus::Unimplemented),
        }
    }
}

impl Bank {
    fn transfer(
        &self,
        payload: &[u8],
        metadata: &BTreeMap<String, String>,
    ) -> Result<Vec<u8>, GrpcStatus> {
        let text = std::str::from_utf8(payload).map_err(|_err| GrpcStatus::InvalidArgument)?;
        let parts: Vec<&str> = text.split(',').collect();
        if parts.len() != 3 {
            return Err(GrpcStatus::InvalidArgument);
        }
        let (from, to) = (parts[0], parts[1]);
        let amount: i64 = parts[2].parse().map_err(|_err| GrpcStatus::InvalidArgument)?;
        let mut state = self.state.lock().map_err(|_poison| GrpcStatus::Internal)?;
        if let Some(key) = metadata.get("idempotency-key")
            && let Some(cached) = state.processed.get(key)
        {
            return Ok(cached.clone());
        }
        let from_balance = state.accounts.get_mut(from).ok_or(GrpcStatus::NotFound)?;
        if *from_balance < amount {
            return Err(GrpcStatus::FailedPrecondition);
        }
        *from_balance -= amount;
        let from_after = *from_balance;
        let to_balance = state.accounts.entry(to.to_string()).or_insert(0);
        *to_balance += amount;
        let to_after = *to_balance;
        let response = format!("{from}:{from_after},{to}:{to_after}").into_bytes();
        if let Some(key) = metadata.get("idempotency-key") {
            state.processed.insert(key.clone(), response.clone());
        }
        Ok(response)
    }

    fn balance(&self, payload: &[u8]) -> Result<Vec<u8>, GrpcStatus> {
        let text = std::str::from_utf8(payload).map_err(|_err| GrpcStatus::InvalidArgument)?;
        // Unknown trailing fields are tolerated: the account is the
        // first `|`-separated segment (forward-compatible payloads).
        let account = text.split('|').next().unwrap_or_default();
        let state = self.state.lock().map_err(|_poison| GrpcStatus::Internal)?;
        state
            .accounts
            .get(account)
            .map_or(Err(GrpcStatus::NotFound), |balance| Ok(balance.to_string().into_bytes()))
    }
}

fn bank_registry() -> Arc<TypedGrpcRegistry> {
    let bank = Bank::default();
    {
        let mut state = bank.state.lock().expect("bank lock");
        state.accounts.insert(String::from("A"), 1_000);
        state.accounts.insert(String::from("B"), 1_000);
    }
    let mut registry = TypedGrpcRegistry::new().with_interceptor_chain(&STAMP_CHAIN);
    registry.register(bank);
    Arc::new(registry)
}

fn context() -> CallContext {
    CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([6; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    )
}

fn run<F>(future: F) -> F::Output
where
    F: std::future::Future,
{
    let waker = std::task::Waker::noop();
    let mut context = std::task::Context::from_waker(waker);
    let mut future = core::pin::pin!(future);
    let mut polls = 0_u64;
    loop {
        match future.as_mut().poll(&mut context) {
            std::task::Poll::Ready(output) => return output,
            std::task::Poll::Pending => {
                polls += 1;
                assert!(polls <= 100_000, "future still pending after {polls} polls");
                std::thread::yield_now();
            }
        }
    }
}

fn auth_metadata(extra: &[(&str, &str)]) -> BTreeMap<String, String> {
    let mut metadata = BTreeMap::from([
        (String::from("authorization"), String::from(AUTH)),
        (
            String::from("traceparent"),
            String::from("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba9027b-01"),
        ),
    ]);
    for (key, value) in extra {
        metadata.insert(String::from(*key), String::from(*value));
    }
    metadata
}

fn bank_client(registry: &Arc<TypedGrpcRegistry>) -> TypedGrpcClient<Bank> {
    TypedGrpcClient::new(Arc::new(RegistryTransport::new(Arc::clone(registry))))
}

#[test]
fn conservation_holds_under_concurrent_transfers() {
    let registry = bank_registry();
    let mut handles = Vec::new();
    for thread_id in 0..8_u32 {
        let client = bank_client(&registry);
        handles.push(std::thread::spawn(move || {
            run(async move {
                let ctx = context();
                for index in 0..25_u32 {
                    let (from, to) = if (thread_id + index) % 2 == 0 { ("A", "B") } else { ("B", "A") };
                    let key = format!("tx-{thread_id}-{index}");
                    let moved = client
                        .call(
                            &ctx,
                            "Transfer",
                            format!("{from},{to},1").into_bytes(),
                            auth_metadata(&[("idempotency-key", &key)]),
                        )
                        .await
                        .expect("transfer succeeds");
                    assert_ne!(moved.len(), 0, "transfer applied");
                }
            });
        }));
    }
    for handle in handles {
        handle.join().expect("worker thread");
    }

    let client = bank_client(&registry);
    let ctx = context();
    let balance = |account: &str| {
        run(client.call(&ctx, "Balance", account.as_bytes().to_vec(), auth_metadata(&[])))
            .expect("balance reads")
    };
    let a: i64 = std::str::from_utf8(&balance("A")).expect("utf8").parse().expect("a balance");
    let b: i64 = std::str::from_utf8(&balance("B")).expect("utf8").parse().expect("b balance");
    assert_eq!(a + b, 2_000, "conservation: total is invariant under concurrency");
    assert!(a >= 0 && b >= 0, "no account went negative: a={a} b={b}");
}

#[test]
fn idempotency_key_replay_applies_once() {
    let registry = bank_registry();
    let client = bank_client(&registry);
    let ctx = context();
    let metadata = auth_metadata(&[("idempotency-key", "pay-1")]);

    let first = run(client.call(&ctx, "Transfer", b"A,B,40".to_vec(), metadata.clone()))
        .expect("first transfer");
    let replay = run(client.call(&ctx, "Transfer", b"A,B,40".to_vec(), metadata))
        .expect("replayed transfer");
    assert_eq!(first, replay, "replay returns the cached response");

    let balance =
        run(client.call(&ctx, "Balance", b"A".to_vec(), auth_metadata(&[]))).expect("balance");
    assert_eq!(balance, b"960", "amount applied exactly once");
}

#[test]
fn missing_auth_and_missing_trace_interceptor_fail_typed() {
    let registry = bank_registry();
    let client = bank_client(&registry);
    let ctx = context();

    let no_auth = BTreeMap::from([(
        String::from("traceparent"),
        String::from("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba9027b-01"),
    )]);
    let err = run(client.call(&ctx, "Balance", b"A".to_vec(), no_auth)).expect_err("no auth");
    assert_eq!(err.kind(), ErrorKind::Unauthorized, "auth failures are 401-class: {err:?}");

    // With the stamp chain the trace requirement passes (covered
    // by every other battery test); with an empty interceptor
    // chain the stamped entry is missing and the call breaks.
    let bank = Bank::default();
    {
        let mut state = bank.state.lock().expect("bank lock");
        state.accounts.insert(String::from("A"), 5);
    }
    let bare_registry = Arc::new(TypedGrpcRegistry::new().with_interceptor_chain(&EMPTY_CHAIN).register(bank).clone());
    let bare_client = bank_client(&bare_registry);
    let err = run(bare_client.call(&ctx, "Balance", b"A".to_vec(), auth_metadata(&[])))
        .expect_err("missing interceptor breaks the call");
    assert_eq!(err.code(), "GRPC_FAILED_PRECONDITION", "trace requirement surfaces typed: {err:?}");
}

#[test]
fn unknown_trailing_fields_are_tolerated() {
    let registry = bank_registry();
    let client = bank_client(&registry);
    let ctx = context();
    let balance = run(client.call(&ctx, "Balance", b"A|future-field|v99".to_vec(), auth_metadata(&[])))
        .expect("forward-compatible payload still reads");
    assert_eq!(balance, b"1000");
}

#[derive(Debug)]
struct DownPort;
impl OutboundGrpcPort for DownPort {
    fn invoke_unary<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<orion_contracts::OperationOutput, DomainError>> {
        Box::pin(async {
            Err(DomainError::new(ErrorKind::Unavailable, "PEER_DOWN", "peer unavailable"))
        })
    }

}

#[test]
fn peer_down_surfaces_typed_error_through_encoded_call() {
    let client = TypedGrpcClient::<Bank>::new(Arc::new(DownPort));
    let ctx = context();
    let encode = |request: &String| Ok::<Vec<u8>, DomainError>(request.clone().into_bytes());
    let decode = |bytes: &[u8]| Ok::<String, DomainError>(String::from_utf8_lossy(bytes).into_owned());
    let err = run(client.call_encoded(
        &ctx,
        "Balance",
        &String::from("A"),
        auth_metadata(&[]),
        &encode,
        &decode,
    ))
    .expect_err("peer down propagates typed");
    assert_eq!(err.kind(), ErrorKind::Unavailable);
    assert_eq!(err.code(), "PEER_DOWN");
}

#[test]
fn wire_frame_smoke_round_trips_through_the_frame_codec() {
    let registry = bank_registry();
    let ctx = context();
    let _ = ctx;

    // Request side: encode a Transfer frame, decode it, dispatch.
    let request_frame =
        encode_grpc_frame(GrpcCompression::Uncompressed, b"A,B,25", 1_024).expect("frame encodes");
    let (compressed, payload) = decode_grpc_frame(&request_frame, 1_024).expect("frame decodes");
    assert!(!compressed);
    let mut metadata = auth_metadata(&[]);
    let response = registry.handle("orion.v1.Bank", "Transfer", payload, &mut metadata).expect("dispatch");
    assert_eq!(response, b"A:975,B:1025");

    // Response side: encode/decode the reply frame intact.
    let response_frame =
        encode_grpc_frame(GrpcCompression::Uncompressed, &response, 1_024).expect("response encodes");
    let (compressed, decoded) = decode_grpc_frame(&response_frame, 1_024).expect("response decodes");
    assert!(!compressed);
    assert_eq!(decoded, b"A:975,B:1025");

    // Corrupted flag byte is rejected by the codec, never dispatched.
    let mut corrupted = request_frame.clone();
    corrupted[0] = 0x7f;
    assert!(decode_grpc_frame(&corrupted, 1_024).is_err(), "illegal flag rejected");
}
