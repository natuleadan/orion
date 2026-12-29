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

        use crate::http_dispatch::dispatch;
        use crate::http_server::HttpRequest;
        use orion_mux::mux::{HttpAdapterResponse, HttpProtocolAdapter, MatchPriority, ProtocolMux};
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
        let mut request = HttpRequest {
            method: String::from("GET"),
            path: String::from("/probe"),
            headers: BTreeMap::new(),
            body: Vec::new(),
            is_http2: false,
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
                &mut request,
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


#[test]
fn trusted_proxy_cidrs_gate_forwarded_headers() {
    use crate::http_dispatch::effective_client_ip;
    use crate::proxy_trust::{is_trusted_proxy, parse_trusted_cidrs};
    use std::net::{IpAddr, Ipv4Addr};

    let lan_list = ["10.0.0.0/8".to_owned()];
    let lan = parse_trusted_cidrs(&lan_list);
    assert!(is_trusted_proxy(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)), &lan));
    assert!(!is_trusted_proxy(IpAddr::V4(Ipv4Addr::new(11, 0, 0, 1)), &lan));
    assert!(!is_trusted_proxy(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        &parse_trusted_cidrs(&Vec::<String>::new())
    ));
    let bad = vec![String::from("not-a-cidr")];
    assert!(!is_trusted_proxy(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        &parse_trusted_cidrs(&bad)
    ));

    let peer: std::net::SocketAddr = "10.0.0.5:5678".parse().expect("peer");
    let mut headers = BTreeMap::new();
    headers.insert(String::from("x-forwarded-for"), String::from("9.9.9.9, 8.8.8.8"));
    let request = crate::http_server::HttpRequest {
        method: String::from("GET"),
        path: String::from("/"),
        headers,
        body: Vec::new(),
        is_http2: false,
    };
    assert_eq!(
        effective_client_ip(peer, &request, &lan, "x-forwarded-for"),
        "8.8.8.8",
        "rightmost untrusted hop wins when trusted"
    );
    let untrusted = parse_trusted_cidrs(&Vec::<String>::new());
    assert_eq!(
        effective_client_ip(peer, &request, &untrusted, "x-forwarded-for"),
        "10.0.0.5",
        "untrusted peers cannot spoof client ip"
    );
}

#[test]
fn traceparent_parses_w3c_and_rejects_junk() {
    use crate::http_dispatch::parse_traceparent;
    use orion_contracts::Uuid;

    let valid = parse_traceparent(Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba9027b-01"))
        .expect("valid");
    assert_eq!(
        valid,
        Uuid::from_bytes([
            0x4b, 0xf9, 0x2f, 0x35, 0x77, 0xb3, 0x4d, 0xa6, 0xa3, 0xce, 0x92, 0x9d,
            0x0e, 0x0e, 0x47, 0x36
        ])
    );
    assert!(parse_traceparent(None).is_none());
    assert!(parse_traceparent(Some("00-xyz")).is_none());
    assert!(parse_traceparent(Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba9027b")).is_none());
    assert!(parse_traceparent(Some("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba9027b-01")).is_none());
    assert!(parse_traceparent(Some("00-00000000000000000000000000000000-00f067aa0ba9027b-01")).is_none());
    assert!(parse_traceparent(Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba9027b-01-extra")).is_none());
}

#[test]
fn traceparent_flows_into_correlation_id() {
    use std::sync::{Arc, Mutex};
    use orion_contracts::{
        BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, OperationCall,
        OperationInvoker, OperationOutput,
    };
    use crate::http_dispatch::dispatch;
    use crate::http_server::HttpRequest;
    use orion_mux::mux::ProtocolMux;
    use crate::pipeline::Pipeline;
    use crate::route_policies::RoutePolicies;

    #[derive(Debug)]
    struct Capturing {
        seen: Arc<Mutex<Vec<CorrelationId>>>,
    }
    impl OperationInvoker for Capturing {
        fn invoke<'a>(
            &'a self,
            ctx: &'a CallContext,
            _call: OperationCall,
        ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            let seen = Arc::clone(&self.seen);
            Box::pin(async move {
                seen.lock().expect("mutex").push(ctx.correlation_id());
                Ok(OperationOutput {
                    status: 200,
                    payload: Vec::new(),
                    metadata: BTreeMap::new(),
                })
            })
        }
    }

    let seen = Arc::new(Mutex::new(Vec::new()));
    let invoker = Capturing { seen: Arc::clone(&seen) };
    let mux = ProtocolMux::new();
    let addr: std::net::SocketAddr = "127.0.0.1:0".parse().expect("addr");
    let cancellation = CancellationToken::new();
    let policies = RoutePolicies::default();
    let mut headers = BTreeMap::new();
    headers.insert(
        String::from("traceparent"),
        String::from("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba9027b-01"),
    );
    let mut request = HttpRequest {
        method: String::from("GET"),
        path: String::from("/t"),
        headers,
        body: Vec::new(),
        is_http2: false,
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        dispatch(&mux, &invoker, &Pipeline::new, &mut request, addr, &policies, &cancellation)
            .await
            .expect("dispatch");
    });
    let seen = seen.lock().expect("mutex");
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].get(),
        orion_contracts::Uuid::from_bytes([
            0x4b, 0xf9, 0x2f, 0x35, 0x77, 0xb3, 0x4d, 0xa6, 0xa3, 0xce, 0x92, 0x9d,
            0x0e, 0x0e, 0x47, 0x36
        ])
    );
}

#[test]
fn untrusted_spoofed_identity_is_stripped_before_auth() {
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use orion_contracts::{CancellationToken, DomainError, ErrorKind};
    use crate::http_dispatch::handle_connection;
    use crate::http_targets::ConnectionTargets;
    use orion_mux::mux::ProtocolMux;
    use crate::pipeline::{AuthHook, Pipeline};
    use crate::route_policies::RoutePolicies;

    #[derive(Debug)]
    struct DenyUnlessSpoofed;
    impl AuthHook for DenyUnlessSpoofed {
        fn authenticate(
            &self,
            headers: &std::collections::BTreeMap<String, String>,
        ) -> Result<Option<String>, DomainError> {
            match headers.get("x-user-id") {
                Some(_) => Ok(Some(String::from("spoofed"))),
                None => Err(DomainError::new(
                    ErrorKind::Unauthorized,
                    "AUTH_REQUIRED",
                    "missing identity",
                )),
            }
        }
    }

    #[derive(Debug)]
    struct Echo;
    impl orion_contracts::OperationInvoker for Echo {
        fn invoke<'a>(
            &'a self,
            _ctx: &'a orion_contracts::CallContext,
            call: orion_contracts::OperationCall,
        ) -> orion_contracts::BoxFuture<'a, Result<orion_contracts::OperationOutput, DomainError>>
        {
            Box::pin(async move {
                Ok(orion_contracts::OperationOutput {
                    status: 200,
                    payload: call.payload,
                    metadata: std::collections::BTreeMap::new(),
                })
            })
        }
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (mut client, server) = tokio::io::duplex(65_536);
        let peer: std::net::SocketAddr = "1.2.3.4:5678".parse().expect("peer");
        let targets = ConnectionTargets {
            mux: Arc::new(ProtocolMux::new()),
            invoker: Arc::new(Echo),
            factory: Arc::new(|| {
                Pipeline::new().with_auth(Box::new(DenyUnlessSpoofed))
            }),
            admission: None,
            policies: std::sync::Arc::new(RoutePolicies {
                trusted_proxies: Vec::new(),
                ..RoutePolicies::default()
            }),
            cancellation: CancellationToken::new(),
            hooks: None,
            transport_security: crate::http_version::TransportSecurity::Plain,
            peer_credentials: None,
        };
        client
            .write_all(
                b"POST /login HTTP/1.1\r\nHost: api.test\r\nContent-Length: 2\r\nx-user-id: admin\r\nConnection: close\r\n\r\n{}",
            )
            .await
            .expect("write request");
        handle_connection(server, peer, targets, crate::HttpTransportVersion::Http1).await;
        let mut out = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(5), client.read_to_end(&mut out))
            .await
            .expect("no hang")
            .expect("read");
        let head = String::from_utf8_lossy(&out);
        assert!(
            head.starts_with("HTTP/1.1 401"),
            "spoofed identity must be stripped, got: {head}"
        );
    });
}

#[test]
fn panicking_handler_yields_500_and_server_survives() {
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use orion_contracts::{CancellationToken, DomainError, OperationCall, OperationInvoker};
    use crate::http_dispatch::handle_connection;
    use crate::http_targets::ConnectionTargets;
    use orion_mux::mux::ProtocolMux;
    use crate::pipeline::Pipeline;
    use crate::route_policies::RoutePolicies;

    #[derive(Debug)]
    struct Boom;
    impl OperationInvoker for Boom {
        fn invoke<'a>(
            &'a self,
            _ctx: &'a orion_contracts::CallContext,
            _call: OperationCall,
        ) -> orion_contracts::BoxFuture<'a, Result<orion_contracts::OperationOutput, DomainError>>
        {
            Box::pin(async move { panic!("adversarial panic") })
        }
    }

    async fn roundtrip() -> String {
        let (mut client, server) = tokio::io::duplex(65_536);
        let peer: std::net::SocketAddr = "1.2.3.4:5678".parse().expect("peer");
        let targets = ConnectionTargets {
            mux: Arc::new(ProtocolMux::new()),
            invoker: Arc::new(Boom),
            factory: Arc::new(Pipeline::new),
            admission: None,
            policies: std::sync::Arc::new(RoutePolicies::default()),
            cancellation: CancellationToken::new(),
            hooks: None,
            transport_security: crate::http_version::TransportSecurity::Plain,
            peer_credentials: None,
        };
        client
            .write_all(b"GET /health HTTP/1.1\r\nHost: api.test\r\nConnection: close\r\n\r\n")
            .await
            .expect("write request");
        handle_connection(server, peer, targets, crate::HttpTransportVersion::Http1).await;
        let mut out = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(5), client.read_to_end(&mut out))
            .await
            .expect("no hang")
            .expect("read");
        String::from_utf8_lossy(&out).into_owned()
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let first = roundtrip().await;
        assert!(
            first.starts_with("HTTP/1.1 500"),
            "panic must become 500, got: {first}"
        );
        let second = roundtrip().await;
        assert!(
            second.starts_with("HTTP/1.1 500"),
            "server must survive panics, got: {second}"
        );
    });
}

#[test]
fn trusted_proxy_still_rejects_crlf_and_duplicate_headers_merge() {
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use orion_contracts::CancellationToken;
    use crate::http_dispatch::handle_connection;
    use crate::http_targets::ConnectionTargets;
    use orion_mux::mux::ProtocolMux;
    use crate::pipeline::Pipeline;
    use crate::route_policies::RoutePolicies;

    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
    runtime.block_on(async {
        let (mut client, server) = tokio::io::duplex(8_192);
        let req = "GET /ok HTTP/1.1\r\nHost: h\r\nX-Forwarded-For: 1.1.1.1\r\nX-Forwarded-For: 2.2.2.2\r\nX-Evil: a\u{202e}b\r\nConnection: close\r\n\r\n".as_bytes();
        client.write_all(req).await.expect("write");
        let peer: std::net::SocketAddr = "10.0.0.5:9000".parse().expect("peer");
        let targets = ConnectionTargets {
            mux: Arc::new(ProtocolMux::new()),
            invoker: Arc::new(crate::access_log_tests::Echo),
            factory: Arc::new(Pipeline::new),
            admission: None,
            policies: std::sync::Arc::new(RoutePolicies { trusted_proxies: vec![String::from("10.0.0.0/8")], trusted_cidrs: crate::proxy_trust::parse_trusted_cidrs(&[String::from("10.0.0.0/8")]), ..RoutePolicies::default() }),
            cancellation: CancellationToken::new(),
            hooks: None,
            transport_security: crate::http_version::TransportSecurity::Plain,
            peer_credentials: None,
        };
        handle_connection(server, peer, targets, crate::HttpTransportVersion::Http1).await;
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.expect("read");
        let text = String::from_utf8_lossy(&out);
        assert!(
            text.starts_with("HTTP/1.1 422") && text.contains("SEC_BIDI_FORBIDDEN"),
            "trusted proxy bidi injection must reject 422: {text}"
        );

        let (mut c2, s2) = tokio::io::duplex(8_192);
        c2.write_all(b"GET /ok HTTP/1.1\r\nHost: h\r\nCookie: a=1\r\nCookie: b=2\r\nContent-Length: 0\r\nContent-Length: 1\r\n\r\n").await.expect("write");
        assert!(crate::http_server::read_request(&mut { s2 }).await.is_err(), "conflicting content-length rejects");
        drop(c2);

        let (mut c3, mut s3) = tokio::io::duplex(8_192);
        c3.write_all(b"GET /ok HTTP/1.1\r\nHost: h\r\nCookie: a=1\r\nCookie: b=2\r\nX-Note: one\r\nX-Note: two\r\n\r\n").await.expect("write");
        let parsed = crate::http_server::read_request(&mut s3).await.expect("merged");
        assert_eq!(parsed.headers.get("cookie").map(String::as_str), Some("a=1; b=2"));
        assert_eq!(parsed.headers.get("x-note").map(String::as_str), Some("one, two"));
    });
}

#[tokio::test]
async fn http1_route_max_bytes_overrides_default_64kib_and_returns_413() {
    use std::sync::Arc;
    use tokio::io::AsyncWriteExt;

    let table = crate::RouteTable::new()
        .group("bulk", crate::RoutePolicy::new().with_max_bytes(80_000))
        .group("tiny", crate::RoutePolicy::new().with_max_bytes(8))
        .route("/bulk", "bulk")
        .route("/tiny", "tiny");
    let factory = Arc::new(move || crate::Pipeline::new().with_route_table(table.clone()));

    let (mut c_bulk, mut s_bulk) = tokio::io::duplex(128 * 1024);
    let body = "a".repeat(70_000);
    let req = format!(
        "POST /bulk HTTP/1.1\r\nHost: h\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    tokio::spawn(async move {
        let _ = c_bulk.write_all(req.as_bytes()).await;
    });
    let parsed = crate::http_server::read_request_with_cap(&mut s_bulk, |path| {
        factory().effective_max_body_bytes(path)
    })
    .await
    .expect("bulk route > 64 KiB allowed");
    assert_eq!(parsed.body.len(), 70_000);

    let (mut c_tiny, mut s_tiny) = tokio::io::duplex(4_096);
    c_tiny
        .write_all(b"POST /tiny HTTP/1.1\r\nHost: h\r\nContent-Length: 12\r\n\r\n123456789012")
        .await
        .expect("write tiny");
    let err = crate::http_server::read_request_with_cap(&mut s_tiny, |path| {
        factory().effective_max_body_bytes(path)
    })
    .await
    .expect_err("tiny route rejects 12 > 8");
    assert_eq!(err.kind(), orion_contracts::ErrorKind::PayloadTooLarge);
    assert_eq!(err.kind().http_status(), 413);
}

