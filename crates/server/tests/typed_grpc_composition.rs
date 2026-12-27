//! Facade composition of typed gRPC services: the same registry
//! serves inbound pipeline dispatch (via `GrpcServiceInvoker`) and
//! outbound typed client calls (via `RegistryTransport`) with
//! identical results.

use std::collections::BTreeMap;
use std::sync::Arc;

use orion_contracts::{
    CallContext, CancellationToken, CorrelationId, DomainError, OperationCall, ProjectionRole,
    ReadConsistency, TenantScope, Uuid,
};
use orion_server::{Pipeline, PipelineRequest};
use orion_transport_grpc::{
    GrpcService, GrpcServiceInvoker, GrpcStatus, RegistryTransport, TypedGrpcClient,
    TypedGrpcRegistry,
};

#[derive(Debug)]
struct Echo;

impl GrpcService for Echo {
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
        CorrelationId::new(Uuid::from_bytes([8; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    )
}

fn run<F: std::future::Future>(future: F) -> F::Output {
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    let mut future = core::pin::pin!(future);
    loop {
        match future.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(output) => return output,
            std::task::Poll::Pending => std::thread::yield_now(),
        }
    }
}

#[test]
fn pipeline_and_typed_client_reach_the_same_service_identically() {
    run(async {
        let mut registry = TypedGrpcRegistry::new();
        registry.register(Echo);
        let registry = Arc::new(registry);
        let ctx = context();
        let empty: BTreeMap<String, String> = BTreeMap::new();
        let call = OperationCall {
            operation: String::from("/orion.v1.Echo/Ping"),
            payload: b"hola".to_vec(),
            metadata: BTreeMap::new(),
        };

        // Inbound composition: the pipeline dispatches into the
        // typed registry through the invoker adapter.
        let invoker = GrpcServiceInvoker::new(Arc::clone(&registry));
        let mut pipeline = Pipeline::new();
        let inbound = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &empty, "POST", "/rpc"))
            .await
            .expect("pipeline dispatch");
        assert_eq!(inbound.status, 200);
        assert_eq!(inbound.payload, b"hola");

        // Outbound composition: the typed client over the same
        // registry returns the identical payload.
        let client = TypedGrpcClient::<Echo>::new(Arc::new(RegistryTransport::new(Arc::clone(
            &registry,
        ))));
        let encode = |request: &String| Ok::<Vec<u8>, DomainError>(request.clone().into_bytes());
        let decode = |bytes: &[u8]| {
            Ok::<String, DomainError>(String::from_utf8_lossy(bytes).into_owned())
        };
        let outbound = client
            .call_encoded(&ctx, "Ping", &String::from("hola"), BTreeMap::new(), &encode, &decode)
            .await
            .expect("typed client call");
        assert_eq!(outbound.as_bytes(), inbound.payload.as_slice(), "local and composed calls agree");
    });
}
