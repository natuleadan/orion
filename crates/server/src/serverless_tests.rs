    use std::collections::BTreeMap;
    use std::sync::Arc;

    use orion_contracts::{
        BoxFuture, CallContext, DomainError, OperationCall, OperationInvoker, OperationOutput,
    };

    use super::{ServerlessApp, ServerlessRequest};
    use orion_mux::mux::{HttpProtocolAdapter, MatchPriority, ProtocolMux};
    use crate::pipeline::Pipeline;
    use crate::route_policies::RoutePolicies;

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

    #[derive(Debug)]
    struct SrvMeta;

    impl HttpProtocolAdapter for SrvMeta {
        fn name(&self) -> &'static str {
            "srv-meta"
        }
        fn matches_http(&self, _method: &str, _path: &str, _upgrade: Option<&str>) -> MatchPriority {
            MatchPriority::NoMatch
        }
        fn routes_metadata(&self) -> &'static [(&'static str, &'static str)] {
            &[("GET", "/srv/{id}")]
        }
    }

    #[tokio::test]
    async fn configured_policies_reach_modelled_dispatch() {
        let mut mux = ProtocolMux::new();
        mux.register_http(Box::new(SrvMeta));
        let policies = RoutePolicies { metrics_opt_ins: crate::route_policies::MetricsOptIns { status: true, ..Default::default() }, ..RoutePolicies::default() };
        let app = ServerlessApp::new(mux, Arc::new(Echo), Arc::new(Pipeline::new))
            .with_policies(policies);
        let response = app
            .handle(ServerlessRequest::new("GET", "/srv/widget"))
            .await;
        assert_eq!(
            response.status, 200,
            "modelled dispatch succeeds, body: {}",
            String::from_utf8_lossy(&response.body)
        );
        let rendered = crate::http_metrics::render_route_status();
        assert!(
            rendered.contains("route=\"/srv/{id}\""),
            "caller policies were applied: {rendered}"
        );
    }
