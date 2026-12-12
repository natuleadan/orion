use super::AppBuilder;
use orion_contracts::{
    AccessLogMode, BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, LogSink,
    OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope,
    Uuid,
};
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Debug)]
struct Echo;

impl OperationInvoker for Echo {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            Ok(OperationOutput { status: 200, payload: call.payload, metadata: BTreeMap::new() })
        })
    }
}

#[derive(Debug, Default)]
struct VecSink;

impl LogSink for VecSink {
    fn emit(&self, _line: &str) {}
}

#[test]
fn builder_propagates_access_log_into_app() {
    let sink: Arc<dyn LogSink> = Arc::new(VecSink);
    let addr: std::net::SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
    let app = AppBuilder::default()
        .with_bind(crate::server_config::BindAddress::Tcp(addr))
        .with_invoker(Arc::new(Echo))
        .with_access_log_sampled(sink, AccessLogMode::All, 500)
        .build()
        .expect("build app with access log");
    assert!(app.access_log.is_some(), "builder access log reaches the built app");

    let bare = AppBuilder::default()
        .with_bind(crate::server_config::BindAddress::Tcp(addr))
        .with_invoker(Arc::new(Echo))
        .build()
        .expect("build app without access log");
    assert!(bare.access_log.is_none(), "access log stays off unless configured");
}

#[test]
fn shared_pre_rate_limit_survives_transport_family() {
    let addr: std::net::SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
    let app = AppBuilder::default()
        .with_bind(crate::server_config::BindAddress::Tcp(addr))
        .with_invoker(Arc::new(Echo))
        .with_transport_family(crate::transport_profile::TransportFamily::Rest)
        .with_shared_guards(
            crate::shared::SharedGuards::new()
                .with_pre_rate_limiter(orion_resilience::RateLimiter::new(1, 60_000)),
        )
        .build()
        .expect("build app with shared guards and family");
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(async {
            let ctx = CallContext::new(
                TenantScope::Global,
                CorrelationId::new(Uuid::from_bytes([7; 16])),
                CancellationToken::new(),
                ReadConsistency::Primary,
                ProjectionRole::Authenticated,
            );
            let call = OperationCall {
                operation: "GET /x".to_owned(),
                payload: Vec::new(),
                metadata: BTreeMap::new(),
            };
            let empty = BTreeMap::new();
            let mut first = (app.factory)();
            let first_out = first
                .invoke(crate::PipelineRequest::new(&ctx, &call, &Echo, &empty, "GET", "/x"))
                .await
                .expect("first request passes the shared limiter");
            assert_eq!(first_out.status, 200, "first request served");
            let mut second = (app.factory)();
            let limited = second
                .invoke(crate::PipelineRequest::new(&ctx, &call, &Echo, &empty, "GET", "/x"))
                .await
                .expect("second request is a terminal 429 output");
            assert_eq!(limited.status, 429, "shared limiter survives the family profile");
            assert_eq!(
                limited.metadata.get("Retry-After").map(String::as_str),
                Some("60"),
                "exact retry-after from the shared limiter window"
            );
        });
}
