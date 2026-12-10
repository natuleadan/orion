//! Typed gRPC service registration and same-process client calls.

use std::collections::BTreeMap;
use std::sync::Arc;

use orion_contracts::{
    CallContext, CancellationToken, CorrelationId, OperationCall, OperationInvoker,
    OutboundGrpcPort, ProjectionRole, ReadConsistency, TenantScope, Uuid,
};
use orion_transport_grpc::{
    EndpointResolver, GrpcClientRegistry, GrpcInterceptorChain, GrpcService, GrpcServiceInvoker,
    GrpcStatus,
    RegistryTransport, TypedGrpcClient, TypedGrpcRegistry,
};

#[derive(Debug)]
struct EchoService;

impl GrpcService for EchoService {
    const SERVICE_NAME: &'static str = "orion.v1.Echo";

    fn methods(&self) -> &'static [&'static str] {
        &["Ping"]
    }

    fn handle(
        &self,
        method: &str,
        payload: &[u8],
        _metadata: &BTreeMap<String, String>,
    ) -> Result<Vec<u8>, GrpcStatus> {
        match method {
            "Ping" => Ok(payload.to_vec()),
            _ => Err(GrpcStatus::Unimplemented),
        }
    }
}

fn context() -> CallContext {
    CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([4; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    )
}

fn run<F>(future: F)
where
    F: std::future::Future<Output = ()>,
{
    // All futures exercised here complete without IO; spin-poll with a
    // noop waker instead of pulling a runtime dependency into tests.
    let waker = std::task::Waker::noop();
    let mut context = std::task::Context::from_waker(waker);
    let mut future = Box::pin(future);
    let mut polls = 0_u64;
    loop {
        match future.as_mut().poll(&mut context) {
            std::task::Poll::Ready(()) => break,
            std::task::Poll::Pending => {
                polls += 1;
                assert!(polls <= 100_000, "future still pending after {polls} polls");
                std::thread::yield_now();
            }
        }
    }
}

static EMPTY_CHAIN: GrpcInterceptorChain<'static> = GrpcInterceptorChain::new(&[]);

fn echo_registry() -> Arc<TypedGrpcRegistry> {
    let mut registry = TypedGrpcRegistry::new();
    registry.register(EchoService);
    Arc::new(registry)
}

#[test]
fn registry_dispatches_typed_services_and_rejects_unknowns() {
    let registry = echo_registry();
    assert_eq!(registry.service_names(), vec!["orion.v1.Echo"]);
    let mut metadata = BTreeMap::new();
    assert_eq!(
        registry.handle("orion.v1.Echo", "Ping", b"hi", &mut metadata),
        Ok(b"hi".to_vec())
    );
    assert_eq!(
        registry.handle("orion.v1.Echo", "Nope", b"hi", &mut metadata),
        Err(GrpcStatus::Unimplemented),
        "undeclared method is unimplemented"
    );
    assert_eq!(
        registry.handle("orion.v1.Missing", "Ping", b"hi", &mut metadata),
        Err(GrpcStatus::Unimplemented),
        "unknown service is unimplemented"
    );
}

#[test]
fn default_chain_rejects_malformed_traceparent_before_dispatch() {
    let registry = echo_registry();
    let mut metadata =
        BTreeMap::from([(String::from("traceparent"), String::from("junk"))]);
    assert_eq!(
        registry.handle("orion.v1.Echo", "Ping", b"hi", &mut metadata),
        Err(GrpcStatus::InvalidArgument),
        "trace interceptor runs before the typed handler"
    );
}

#[test]
fn empty_chain_skips_trace_validation() {
    let mut registry = TypedGrpcRegistry::new().with_interceptor_chain(&EMPTY_CHAIN);
    registry.register(EchoService);
    let mut metadata =
        BTreeMap::from([(String::from("traceparent"), String::from("junk"))]);
    assert_eq!(
        registry.handle("orion.v1.Echo", "Ping", b"hi", &mut metadata),
        Ok(b"hi".to_vec()),
        "without the trace interceptor the same call dispatches"
    );
}

#[test]
fn typed_client_calls_registry_in_same_process() {
    run(async {
        let registry = echo_registry();
        let port: Arc<dyn OutboundGrpcPort> = Arc::new(RegistryTransport::new(registry));
        let client = TypedGrpcClient::<EchoService>::new(port);
        let ctx = context();
        let echoed = client
            .call(&ctx, "Ping", b"hello".to_vec(), BTreeMap::new())
            .await
            .expect("typed call succeeds");
        assert_eq!(echoed, b"hello");

        let missing = client
            .call(&ctx, "Nope", b"hello".to_vec(), BTreeMap::new())
            .await
            .expect_err("undeclared method fails");
        assert_eq!(missing.code(), "GRPC_UNIMPLEMENTED");
    });
}

#[test]
fn service_invoker_serves_registry_through_operation_port() {
    run(async {
        let invoker = GrpcServiceInvoker::new(echo_registry());
        let ctx = context();
        let call = OperationCall {
            operation: String::from("/orion.v1.Echo/Ping"),
            payload: b"ping".to_vec(),
            metadata: BTreeMap::new(),
        };
        let output = invoker.invoke(&ctx, call).await.expect("invoker dispatches");
        assert_eq!(output.payload, b"ping");
        assert_eq!(output.status, 200);

        let bad = OperationCall {
            operation: String::from("/orion.v1.Missing/Ping"),
            payload: Vec::new(),
            metadata: BTreeMap::new(),
        };
        let err = invoker.invoke(&ctx, bad).await.expect_err("unknown service");
        assert_eq!(err.code(), "GRPC_UNIMPLEMENTED");

        let malformed = OperationCall {
            operation: String::from("no-slash"),
            payload: Vec::new(),
            metadata: BTreeMap::new(),
        };
        let err = invoker.invoke(&ctx, malformed).await.expect_err("malformed operation");
        assert_eq!(err.code(), "GRPC_INVALID_ARGUMENT");
    });
}

#[test]
fn named_client_registry_resolves_by_name_only() {
    run(async {
        let registry = echo_registry();
        let port: Arc<dyn OutboundGrpcPort> = Arc::new(RegistryTransport::new(registry));
        let mut clients = GrpcClientRegistry::new();
        clients.register("echo-svc", port);
        let ctx = context();
        let echoed = clients
            .typed_call::<EchoService>("echo-svc", &ctx, "Ping", b"hi".to_vec(), BTreeMap::new())
            .await
            .expect("named typed call succeeds");
        assert_eq!(echoed, b"hi");

        let missing = clients
            .typed_call::<EchoService>("absent", &ctx, "Ping", b"hi".to_vec(), BTreeMap::new())
            .await
            .expect_err("unknown client name");
        assert_eq!(missing.code(), "GRPC_UNAVAILABLE");
    });
}

#[test]
fn reregistering_a_service_replaces_the_previous_handler() {
    #[derive(Debug)]
    struct SecondEcho;
    impl GrpcService for SecondEcho {
        const SERVICE_NAME: &'static str = "orion.v1.Echo";

        fn handle(
            &self,
            method: &str,
            payload: &[u8],
            _metadata: &BTreeMap<String, String>,
        ) -> Result<Vec<u8>, GrpcStatus> {
            match method {
                "Ping" => Ok(format!("second:{}", String::from_utf8_lossy(payload)).into_bytes()),
                _ => Err(GrpcStatus::Unimplemented),
            }
        }
    }

    let mut registry = TypedGrpcRegistry::new();
    registry.register(EchoService);
    registry.register(SecondEcho);
    assert_eq!(registry.service_names(), vec!["orion.v1.Echo"], "replacement keeps one entry");
    let mut metadata = BTreeMap::new();
    assert_eq!(
        registry.handle("orion.v1.Echo", "Ping", b"hi", &mut metadata),
        Ok(b"second:hi".to_vec())
    );
}

#[test]
fn cancelled_context_never_reaches_the_handler() {
    #[derive(Debug)]
    struct FlagService {
        invoked: Arc<std::sync::atomic::AtomicBool>,
    }
    impl GrpcService for FlagService {
        const SERVICE_NAME: &'static str = "orion.v1.Flagged";

        fn handle(
            &self,
            _method: &str,
            payload: &[u8],
            _metadata: &BTreeMap<String, String>,
        ) -> Result<Vec<u8>, GrpcStatus> {
            self.invoked.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(payload.to_vec())
        }
    }

    run(async {
        let invoked = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut registry = TypedGrpcRegistry::new();
        registry.register(FlagService { invoked: Arc::clone(&invoked) });
        let port: Arc<dyn OutboundGrpcPort> =
            Arc::new(RegistryTransport::new(Arc::new(registry)));
        let client = TypedGrpcClient::<FlagService>::new(port);
        let token = CancellationToken::new();
        token.cancel();
        let ctx = CallContext::new(
            TenantScope::Global,
            CorrelationId::new(Uuid::from_bytes([4; 16])),
            token,
            ReadConsistency::Primary,
            ProjectionRole::Authenticated,
        );
        let err = client
            .call(&ctx, "Ping", b"hi".to_vec(), BTreeMap::new())
            .await
            .expect_err("cancelled call fails");
        assert_eq!(err.code(), "GRPC_CANCELLED");
        assert!(
            !invoked.load(std::sync::atomic::Ordering::SeqCst),
            "handler must not run for a cancelled call"
        );
    });
}

#[test]
fn malformed_operation_edges_are_pinned() {
    run(async {
        let invoker = GrpcServiceInvoker::new(echo_registry());
        let ctx = context();
        for (operation, code) in [
            ("", "GRPC_INVALID_ARGUMENT"),
            ("/", "GRPC_INVALID_ARGUMENT"),
            ("/orion.v1.Echo", "GRPC_INVALID_ARGUMENT"),
            ("/orion.v1.Echo/", "GRPC_INVALID_ARGUMENT"),
            ("//orion.v1.Echo/Ping", "GRPC_INVALID_ARGUMENT"),
            ("a/b/c", "GRPC_UNIMPLEMENTED"),
        ] {
            let call = OperationCall {
                operation: String::from(operation),
                payload: Vec::new(),
                metadata: BTreeMap::new(),
            };
            let err = invoker
                .invoke(&ctx, call)
                .await
                .expect_err("rejected operation");
            assert_eq!(err.code(), code, "operation {operation:?} maps to {code}");
        }
    });
}

struct EmptyResolver;
impl EndpointResolver for EmptyResolver {
    fn resolve(&self, _target: &str) -> Result<Vec<String>, GrpcStatus> {
        Ok(Vec::new())
    }
}


#[test]
fn endpoint_resolvers_parse_schemes_and_update_client() {
    use orion_transport_grpc::{
        DirectEndpointResolver, DnsEndpointResolver, EndpointResolver, GrpcClient,
    };

    let direct = DirectEndpointResolver;
    assert_eq!(direct.resolve("direct:///127.0.0.1:50051"), Ok(vec!["127.0.0.1:50051".to_string()]));
    assert_eq!(direct.resolve("127.0.0.1:50051"), Ok(vec!["127.0.0.1:50051".to_string()]));
    assert_eq!(direct.resolve("dns:///example.test:443"), Err(GrpcStatus::InvalidArgument));
    assert_eq!(direct.resolve("direct://"), Err(GrpcStatus::InvalidArgument));
    assert_eq!(direct.resolve(""), Err(GrpcStatus::InvalidArgument));

    let dns = DnsEndpointResolver;
    let resolved = dns.resolve("dns:///localhost:50051").expect("localhost resolves");
    assert!(
        resolved.iter().any(|endpoint| endpoint.ends_with(":50051")),
        "dns resolution keeps the declared port: {resolved:?}"
    );
    assert_eq!(dns.resolve("dns:///localhost:notaport"), Err(GrpcStatus::InvalidArgument));
    assert_eq!(dns.resolve("direct:///localhost:50051"), Err(GrpcStatus::InvalidArgument));
    assert_eq!(dns.resolve("dns://[::1]"), Ok(vec!["[::1]:443".to_string()]));
    assert_eq!(dns.resolve("dns://[::1]:50051"), Ok(vec!["[::1]:50051".to_string()]));
    assert_eq!(dns.resolve("dns://:50051"), Err(GrpcStatus::InvalidArgument));
    assert_eq!(dns.resolve("dns://::1"), Err(GrpcStatus::InvalidArgument));
    assert_eq!(dns.resolve("127.0.0.1:50051"), Ok(vec!["127.0.0.1:50051".to_string()]), "bare dns target accepted");
    assert_eq!(direct.resolve("DIRECT://127.0.0.1:50051"), Ok(vec!["127.0.0.1:50051".to_string()]));
    assert_eq!(direct.resolve("direct:/127.0.0.1:50051"), Err(GrpcStatus::InvalidArgument));
    assert_eq!(direct.resolve("direct://127.0.0.1:50051/path"), Err(GrpcStatus::InvalidArgument));
    assert_eq!(direct.resolve("direct:///"), Err(GrpcStatus::InvalidArgument));

    let mut client = GrpcClient::new(3, 60_000);
    client.resolve_endpoints(&direct, "direct:///127.0.0.1:50051").expect("direct resolves");
    assert_eq!(client.endpoints(), ["127.0.0.1:50051"]);
    client.resolve_endpoints(&EmptyResolver, "anything").expect("empty resolution is tolerated");
    assert_eq!(client.endpoints(), ["127.0.0.1:50051"], "empty resolution keeps current endpoints");
    assert_eq!(
        client.resolve_endpoints(&direct, "dns:///127.0.0.1:50051"),
        Err(GrpcStatus::InvalidArgument)
    );
    assert_eq!(client.endpoints(), ["127.0.0.1:50051"], "failed resolution keeps endpoints");
}
