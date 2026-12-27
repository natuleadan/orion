//! Production WebSocket upgrade dispatch tests (feature `wss`).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use orion_contracts::{
    BoxFuture, CallContext, DomainError, ErrorKind, OperationCall, OperationInvoker, OperationOutput,
};
use orion_transport_wss::{HandshakePolicy, RoomHub};
use tokio::runtime::Builder;

use crate::http_dispatch::dispatch;
use crate::http_server::HttpRequest;
use orion_mux::mux::ProtocolMux;
use crate::pipeline::Pipeline;
use crate::route_policies::RoutePolicies;
use crate::wss_gateway::WssGateway;

#[derive(Debug)]
struct Stub;

impl OperationInvoker for Stub {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async {
            Ok(OperationOutput {
                status: 200,
                payload: Vec::new(),
                metadata: BTreeMap::new(),
            })
        })
    }
}

fn upgrade_request(origin: &str) -> HttpRequest {
    HttpRequest {
        method: String::from("GET"),
        path: String::from("/ws"),
        headers: BTreeMap::from([
            (String::from("upgrade"), String::from("websocket")),
            (String::from("connection"), String::from("Upgrade")),
            (String::from("sec-websocket-version"), String::from("13")),
            (
                String::from("sec-websocket-key"),
                String::from("dGhlIHNhbXBsZSBub25jZQ=="),
            ),
            (String::from("origin"), String::from(origin)),
        ]),
        body: Vec::new(),
        is_http2: false,
    }
}

#[test]
fn dispatch_hands_websocket_upgrades_to_the_production_gateway() {
    let gateway = Arc::new(WssGateway::new(
        HandshakePolicy::new(["https://app.example.test"]),
        Arc::new(Mutex::new(RoomHub::new())),
    ));
    let policies = RoutePolicies {
        #[cfg(feature = "auth")]
        auth: None,
        wss: Some(Arc::clone(&gateway)),
        https_policy: crate::route_policies::HttpsPolicy::Optional,
        trusted_proxies: Vec::new(),
        ..RoutePolicies::default()
    };
    let addr: SocketAddr = "127.0.0.1:0".parse().expect("addr");
    let runtime = Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let mux = ProtocolMux::new();
        let invoker = Stub;
        let factory = Pipeline::new;
        let ok = dispatch(
            &mux,
            &invoker,
            &factory,
            &mut upgrade_request("https://app.example.test"),
            addr,
            &policies,
            &orion_contracts::CancellationToken::new(),
        )
        .await
        .expect("upgrade");
        assert_eq!(ok.0, 101);
        assert!(String::from_utf8_lossy(&ok.1).contains("Sec-WebSocket-Accept:"));

        let denied = dispatch(
            &mux,
            &invoker,
            &factory,
            &mut upgrade_request("https://evil.example.test"),
            addr,
            &policies,
            &orion_contracts::CancellationToken::new(),
        )
        .await
        .expect_err("origin denied");
        assert_eq!(denied.kind(), ErrorKind::Forbidden);
    });
}
