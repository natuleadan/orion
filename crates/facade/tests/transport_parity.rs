//! Uniform quota parity across all six transport families.

use std::collections::BTreeMap;
use std::sync::Arc;

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, OperationCall,
    OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid,
};
use orion_facade::{
    H3_MAX_PAYLOAD_BYTES, Pipeline, PipelineRequest, SSE_MAX_PAYLOAD_BYTES, TransportFamily,
    TransportProfile, UDP_MAX_PAYLOAD_BYTES, transport_quotas::apply_family,
};

struct EchoInvoker;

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

fn request<'a>(
    ctx: &'a CallContext,
    call: &'a OperationCall,
    invoker: &'a dyn OperationInvoker,
    headers: &'a BTreeMap<String, String>,
) -> PipelineRequest<'a> {
    PipelineRequest::new(ctx, call, invoker, headers, "POST", "/orders")
}

fn call(payload: Vec<u8>) -> OperationCall {
    OperationCall {
        operation: String::from("orders.create"),
        payload,
        metadata: BTreeMap::new(),
    }
}

struct BigInvoker;

impl OperationInvoker for BigInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async {
            Ok(OperationOutput {
                status: 200,
                payload: vec![0_u8; 65_537],
                metadata: BTreeMap::new(),
            })
        })
    }
}

fn context() -> CallContext {
    CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([7; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    )
}

#[test]
fn six_families_install_the_same_quota_shape() {
    assert_eq!(SSE_MAX_PAYLOAD_BYTES, 1_048_576, "SSE ceiling must be 1 MiB");
    assert_eq!(H3_MAX_PAYLOAD_BYTES, 4_194_304, "H3 ceiling must be 4 MiB");
    assert_eq!(UDP_MAX_PAYLOAD_BYTES, 65_536, "UDP ceiling must be 64 KiB");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let families = [
        TransportFamily::Rest,
        TransportFamily::Wss,
        TransportFamily::Grpc,
        TransportFamily::Sse,
        TransportFamily::H3,
        TransportFamily::Udp,
    ];
    for family in families {
        let profile = TransportProfile::for_family(family);
        let quota = profile.uniform_quota();
        assert_eq!(
            quota.max_response_bytes(),
            family.max_payload_bytes(),
            "{} must expose its payload ceiling as the response quota",
            family.name()
        );

        let mut pipeline = profile.configure(Pipeline::new());
        let ctx = context();
        let invoker = EchoInvoker;
        let headers = BTreeMap::new();
        let within = usize::try_from(family.max_payload_bytes()).expect("fits usize");
        let in_range = call(vec![0_u8; within]);
        let output = rt
            .block_on(pipeline.invoke(request(&ctx, &in_range, &invoker, &headers)))
            .expect("in-range payload accepted");
        assert_eq!(output.status, 200, "{} must serve in-range payloads", family.name());

        let beyond = within + 1;
        let out_of_range = call(vec![0_u8; beyond]);
        let err = rt
            .block_on(pipeline.invoke(request(&ctx, &out_of_range, &invoker, &headers)))
            .expect_err("out-of-range payload must be rejected");
        assert!(
            matches!(
                err.kind(),
                orion_contracts::ErrorKind::Unavailable
                    | orion_contracts::ErrorKind::Conflict
                    | orion_contracts::ErrorKind::PayloadTooLarge
            ),
            "{} must fail closed when its payload or in-flight budget is exceeded: {err:?}",
            family.name()
        );
        assert_eq!(
            pipeline.uniform_quota().expect("quota installed").in_use(),
            0,
            "{} must not leak memory on rejection",
            family.name()
        );

        let factory = apply_family(Arc::new(Pipeline::new), Some(family));
        let mut installed = factory();
        let err = rt
            .block_on(installed.invoke(request(&ctx, &out_of_range, &invoker, &headers)))
            .expect_err("selected family profile must be installed by the factory");
        assert!(matches!(
            err.kind(),
            orion_contracts::ErrorKind::Unavailable
                | orion_contracts::ErrorKind::Conflict
                | orion_contracts::ErrorKind::PayloadTooLarge
        ));
    }
}

#[test]
fn many_chunks_keep_in_flight_memory_bounded() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let mut pipeline = TransportProfile::for_family(TransportFamily::Udp).configure(Pipeline::new());
    let ctx = context();
    let invoker = EchoInvoker;
    let headers = BTreeMap::new();
    for _ in 0..1_000 {
        let chunk = call(vec![7_u8; 1_024]);
        rt.block_on(pipeline.invoke(request(&ctx, &chunk, &invoker, &headers)))
            .expect("small chunk within budget");
        assert_eq!(
            pipeline.uniform_quota().expect("quota installed").in_use(),
            0,
            "in-flight memory must be released after every chunk"
        );
    }
    let oversized = call(vec![0_u8; 65_537]);
    assert!(
        rt.block_on(pipeline.invoke(request(&ctx, &oversized, &invoker, &headers))).is_err(),
        "a single chunk beyond the O(1) budget must be rejected"
    );
    assert_eq!(
        pipeline.uniform_quota().expect("quota installed").in_use(),
        0,
        "a rejected invoke must not leak in-flight memory"
    );
}

#[test]
fn egress_ceiling_is_enforced_by_the_installed_profile() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let mut pipeline = TransportProfile::for_family(TransportFamily::Udp).configure(Pipeline::new());
    let ctx = context();
    let call = call(Vec::new());
    let headers = BTreeMap::new();
    let err = rt
        .block_on(pipeline.invoke(request(&ctx, &call, &BigInvoker, &headers)))
        .expect_err("oversized response must be rejected");
    assert_eq!(err.code(), "UNIFORM_RESPONSE_LIMIT");
}
