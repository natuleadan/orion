//! Production dispatch tests for the operational server profile.

use std::collections::BTreeMap;

#[test]
    fn dispatch_passes_invoker_to_http_adapters() {
        use std::net::SocketAddr;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        use orion_contracts::{
            BoxFuture, CallContext, CancellationToken, DomainError, OperationCall, OperationInvoker,
            OperationOutput,
        };

        use crate::http_server::{HttpRequest, dispatch};
        use crate::mux::{HttpAdapterResponse, HttpProtocolAdapter, MatchPriority, ProtocolMux};
        use crate::pipeline::Pipeline;
        use crate::route_policies::RoutePolicies;

        #[derive(Debug)]
        struct Stub;

        impl OperationInvoker for Stub {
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

        #[derive(Debug)]
        struct Probe {
            observed: Arc<AtomicBool>,
        }

        impl HttpProtocolAdapter for Probe {
            fn name(&self) -> &'static str {
                "invoker-probe"
            }
            fn matches_http(&self, method: &str, path: &str, _upgrade: Option<&str>) -> MatchPriority {
                if method == "GET" && path == "/probe" {
                    MatchPriority::Dedicated
                } else {
                    MatchPriority::NoMatch
                }
            }
            fn handle_http(
                &self,
                _method: &str,
                _path: &str,
                _body: &[u8],
                _headers: &BTreeMap<String, String>,
                invoker: Option<&dyn OperationInvoker>,
            ) -> Option<Result<HttpAdapterResponse, DomainError>> {
                self.observed.store(invoker.is_some(), Ordering::Relaxed);
                Some(Ok(HttpAdapterResponse {
                    status: 200,
                    body: b"ok".to_vec(),
                    headers: BTreeMap::new(),
                }))
            }
        }

        let observed = Arc::new(AtomicBool::new(false));
        let mut mux = ProtocolMux::new();
        mux.register_http(Box::new(Probe {
            observed: Arc::clone(&observed),
        }));
        let request = HttpRequest {
            method: String::from("GET"),
            path: String::from("/probe"),
            headers: BTreeMap::new(),
            body: Vec::new(),
        };
        let addr: SocketAddr = "127.0.0.1:0".parse().expect("addr");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let response = dispatch(
                &mux,
                &Stub,
                &Pipeline::new,
                &request,
                addr,
                &RoutePolicies::default(),
                &CancellationToken::new(),
            )
            .await
            .expect("dispatch");
            assert_eq!(response.0, 200);
        });
        assert!(observed.load(Ordering::Relaxed));
    }

