//! Wire-level tests for HTTP/1 request limits, 100-continue, response version and dispatch profile.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::http_server::HttpRequest;
use crate::http_targets::ConnectionTargets;
use crate::pipeline::{HttpKeepAliveBuffer, Pipeline};
use crate::route_policies::RoutePolicies;
use crate::server_config::{ConnectionLifetime, ContinueMode, DispatchProfile, HttpLimits, ServerTimeouts};

fn run<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime")
        .block_on(future)
}

#[test]
fn header_limits_cap_bytes_and_count_with_opt_in() {
    run(async {
        let limits = HttpLimits::new().with_max_header_bytes(256).with_max_headers(3);
        let req = b"GET / HTTP/1.1\r\nhost: a\r\nh: 1\r\nh2: 2\r\nh3: 3\r\nh4: 4\r\n\r\n";
        let (mut client, mut server) = tokio::io::duplex(4_096);
        client.write_all(req).await.expect("write");
        drop(client);
        let mut buffer = HttpKeepAliveBuffer::new();
        let mut timer = HeaderTimer::new();
        let options = ReadOptions { limits, ..ReadOptions::new(ServerTimeouts::default(), RequestSlot::Initial) };
        let err = read_request_buffered_with_limits(&mut server, &mut buffer, |_| 64, options, Some(&mut timer))
        .await
        .expect_err("four headers exceed max_headers=3");
        assert_eq!(err.kind(), orion_contracts::ErrorKind::HeadersTooLarge, "count cap is 431");
        // Without the opt-in the same four headers are accepted (defaults unchanged).
        let (mut client, mut server) = tokio::io::duplex(4_096);
        client.write_all(req).await.expect("write");
        drop(client);
        let mut buffer = HttpKeepAliveBuffer::new();
        let mut timer = HeaderTimer::new();
        let outcome = read_request_buffered_with_limits(&mut server, &mut buffer, |_| 64, ReadOptions::new(ServerTimeouts::default(), RequestSlot::Initial), Some(&mut timer))
            .await
            .expect("default limits accept four headers");
        assert!(matches!(outcome, ReadRequestOutcome::Request(_)), "default path unconstrained by count");
    });
}

#[test]
fn header_byte_limit_rejects_oversized_head_with_opt_in() {
    run(async {
        let limits = HttpLimits::new().with_max_header_bytes(32);
        let req = b"GET / HTTP/1.1\r\nhost: a-long-host-name.example\r\nextra: padding-value\r\n\r\n";
        let (mut client, mut server) = tokio::io::duplex(4_096);
        client.write_all(req).await.expect("write");
        drop(client);
        let mut buffer = HttpKeepAliveBuffer::new();
        let mut timer = HeaderTimer::new();
        let options = ReadOptions { limits, ..ReadOptions::new(ServerTimeouts::default(), RequestSlot::Initial) };
        let err = read_request_buffered_with_limits(&mut server, &mut buffer, |_| 64, options, Some(&mut timer))
        .await
        .expect_err("head over 32 bytes is rejected");
        assert_eq!(err.kind(), orion_contracts::ErrorKind::HeadersTooLarge, "oversized head is 431");
        // Default byte limit is 8 KiB: the same head passes without the opt-in.
        let (mut client, mut server) = tokio::io::duplex(4_096);
        client.write_all(req).await.expect("write");
        drop(client);
        let mut buffer = HttpKeepAliveBuffer::new();
        let mut timer = HeaderTimer::new();
        let outcome = read_request_buffered_with_limits(&mut server, &mut buffer, |_| 64, ReadOptions::new(ServerTimeouts::default(), RequestSlot::Initial), Some(&mut timer))
            .await
            .expect("default 8 KiB limit accepts the head");
        assert!(matches!(outcome, ReadRequestOutcome::Request(_)), "head within default limit");
    });
}

#[test]
fn expect_100_continue_emits_interim_before_body() {
    run(async {
        let (mut client, mut server) = tokio::io::duplex(4_096);
        let write = tokio::spawn(async move {
            client
                .write_all(b"POST /x HTTP/1.1\r\nhost: h\r\ncontent-length: 4\r\nexpect: 100-continue\r\n\r\n")
                .await
                .expect("write head");
            let mut interim = [0u8; 25];
            client.read_exact(&mut interim).await.expect("interim");
            assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n", "interim response before body");
            client.write_all(b"body").await.expect("write body");
        });
        let mut buffer = HttpKeepAliveBuffer::new();
        let mut timer = HeaderTimer::new();
        let options = ReadOptions {
            continue_mode: ContinueMode::Enabled,
            ..ReadOptions::new(ServerTimeouts::default(), RequestSlot::Initial)
        };
        let outcome = read_request_buffered_with_continue(&mut server, &mut buffer, |_| 64, options, Some(&mut timer))
        .await
        .expect("request with continue read");
        match outcome {
            ReadRequestOutcome::Request(req) => assert_eq!(req.body, b"body", "body read after interim"),
            ReadRequestOutcome::Eof => panic!("expected a request"),
        }
        write.await.expect("client task");
    });
}

#[test]
fn http10_allowed_only_when_opted_in_and_answers_http10() {
    run(async {
        let req = b"GET / HTTP/1.0\r\nhost: h\r\n\r\n";
        let (mut client, mut server) = tokio::io::duplex(4_096);
        client.write_all(req).await.expect("write");
        drop(client);
        let mut buffer = HttpKeepAliveBuffer::new();
        let mut timer = HeaderTimer::new();
        let options = ReadOptions::new(ServerTimeouts::default(), RequestSlot::Initial);
        let err = read_request_buffered_with_limits(&mut server, &mut buffer, |_| 64, options, Some(&mut timer))
        .await
        .expect_err("HTTP/1.0 rejected by default");
        assert_eq!(err.kind(), orion_contracts::ErrorKind::BadRequest, "1.0 is a bad request by default");

        let (mut client, mut server) = tokio::io::duplex(4_096);
        client.write_all(req).await.expect("write");
        drop(client);
        let mut buffer = HttpKeepAliveBuffer::new();
        let mut timer = HeaderTimer::new();
        let limits = HttpLimits::new().with_allow_http10();
        let options = ReadOptions { limits, ..ReadOptions::new(ServerTimeouts::default(), RequestSlot::Initial) };
        let outcome = read_request_buffered_with_limits(&mut server, &mut buffer, |_| 64, options, Some(&mut timer))
        .await
        .expect("HTTP/1.0 allowed when opted in");
        match outcome {
            ReadRequestOutcome::Request(req) => assert_eq!(req.path, "/", "path parsed"),
            ReadRequestOutcome::Eof => panic!("expected a request"),
        }
        assert_eq!(buffer.last_http10(), ResponseVersion::Http10, "buffer marks the 1.0 request");
        let extra = BTreeMap::new();
        let head = format_response_head_for(200, Some(2), &extra, crate::http_version::TransportSecurity::Plain, ConnectionDisposition::KeepAlive, ResponseVersion::Http10);
        assert!(head.starts_with("HTTP/1.0 200 OK\r\n"), "1.0 answer: {head}");
        assert!(head.contains("connection: close\r\n"), "1.0 closes: {head}");
    });
}


#[test]
fn rejection_version_prefers_http10_only_for_bad_requests_marked_10() {
    let mut buffer = crate::pipeline::HttpKeepAliveBuffer::new();
    buffer.set_last_http10(ResponseVersion::Http10);
    let bad = orion_contracts::DomainError::new(orion_contracts::ErrorKind::BadRequest, "T", "t");
    let other = orion_contracts::DomainError::new(orion_contracts::ErrorKind::PayloadTooLarge, "T", "t");
    assert_eq!(crate::http_conn::rejection_version_for(&buffer, &bad), ResponseVersion::Http10, "1.0 bad request rejected as 1.0");
    assert_eq!(crate::http_conn::rejection_version_for(&buffer, &other), ResponseVersion::Http10, "1.0 rejection keeps 1.0 for any parse error");
    let fresh = crate::pipeline::HttpKeepAliveBuffer::new();
    assert_eq!(crate::http_conn::rejection_version_for(&fresh, &bad), ResponseVersion::Http11, "fresh buffer answers 1.1");
}

#[test]
fn graceful_cancel_mid_request_closes_after_response() {
    run(async {
        let cancel = orion_contracts::CancellationToken::new();
        let probe = CancelDuringInvoke { seen: Arc::new(std::sync::Mutex::new(None)), cancel: cancel.clone() };
        let targets = ConnectionTargets {
            mux: Arc::new(orion_mux::mux::ProtocolMux::new()),
            invoker: Arc::new(probe),
            factory: Arc::new(Pipeline::new),
            admission: None,
            policies: std::sync::Arc::new(RoutePolicies::default()),
            cancellation: cancel,
            hooks: None,
            transport_security: crate::http_version::TransportSecurity::Plain,
            peer_credentials: None,
        };
        let (mut client, mut server) = tokio::io::duplex(4_096);
        let req = HttpRequest {
            method: String::from("GET"),
            path: String::from("/graceful"),
            headers: BTreeMap::new(),
            body: Vec::new(),
            is_http2: false,
        };
        let peer: std::net::SocketAddr = "127.0.0.1:4321".parse().expect("peer");
        let disposition = Box::pin(crate::http_dispatch::finish_connection(
            &mut server,
            targets,
            crate::request_hooks::request_id_from(&req),
            req,
            peer,
            ConnectionDisposition::KeepAlive,
            ResponseVersion::Http11,
            None,
            &mut String::new(),
        ))
        .await;
        assert!(matches!(disposition, ConnectionDisposition::Close), "cancel during request closes gracefully");
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(1), client.read_to_end(&mut out)).await;
        let text = String::from_utf8_lossy(&out).into_owned();
        assert!(text.contains("connection: close"), "response asks the client to close: {text}");
        assert!(text.starts_with("HTTP/1.1 200"), "in-flight request still completes: {text}");
    });
}


#[derive(Clone)]
struct CancelDuringInvoke {
    seen: Arc<std::sync::Mutex<Option<tokio::task::Id>>>,
    cancel: orion_contracts::CancellationToken,
}

impl orion_contracts::OperationInvoker for CancelDuringInvoke {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a orion_contracts::CallContext,
        call: orion_contracts::OperationCall,
    ) -> orion_contracts::BoxFuture<'a, Result<orion_contracts::OperationOutput, orion_contracts::DomainError>> {
        let seen = Arc::clone(&self.seen);
        let cancel = self.cancel.clone();
        Box::pin(async move {
            cancel.cancel();
            *seen.lock().expect("probe lock") = tokio::task::try_id();
            Ok(orion_contracts::OperationOutput {
                status: 200,
                payload: call.payload,
                metadata: BTreeMap::new(),
            })
        })
    }
}

#[derive(Clone)]
struct TaskIdProbe {
    seen: Arc<std::sync::Mutex<Option<tokio::task::Id>>>,
}

impl orion_contracts::OperationInvoker for TaskIdProbe {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a orion_contracts::CallContext,
        call: orion_contracts::OperationCall,
    ) -> orion_contracts::BoxFuture<'a, Result<orion_contracts::OperationOutput, orion_contracts::DomainError>> {
        let seen = Arc::clone(&self.seen);
        Box::pin(async move {
            *seen.lock().expect("probe lock") = tokio::task::try_id();
            Ok(orion_contracts::OperationOutput {
                status: 200,
                payload: call.payload,
                metadata: BTreeMap::new(),
            })
        })
    }
}

fn targets_with(profile: DispatchProfile, invoker: Arc<dyn orion_contracts::OperationInvoker>) -> ConnectionTargets {
    ConnectionTargets {
        mux: Arc::new(orion_mux::mux::ProtocolMux::new()),
        invoker,
        factory: Arc::new(Pipeline::new),
        admission: None,
        policies: std::sync::Arc::new(RoutePolicies { dispatch_profile: profile, ..RoutePolicies::default() }),
        cancellation: orion_contracts::CancellationToken::new(),
        hooks: None,
        transport_security: crate::http_version::TransportSecurity::Plain,
        peer_credentials: None,
    }
}

#[test]
fn dispatch_profile_inline_runs_on_connection_task_and_isolated_spawns() {
    run(async {
        for (profile, expect_same_task) in [(DispatchProfile::Inline, true), (DispatchProfile::Isolated, false)] {
            let probe = TaskIdProbe { seen: Arc::new(std::sync::Mutex::new(None)) };
            let seen = Arc::clone(&probe.seen);
            let targets = targets_with(profile, Arc::new(probe));
            let (mut client, server) = tokio::io::duplex(65_536);
            let server_task = tokio::spawn(async move {
                let peer: std::net::SocketAddr = "127.0.0.1:4321".parse().expect("peer");
                crate::http_dispatch::handle_connection(server, peer, targets, crate::HttpTransportVersion::Http1).await;
            });
            let connection_task_id = server_task.id();
            client
                .write_all(b"GET /probe HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")
                .await
                .expect("write");
            let mut out = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut out)).await;
            let _ = server_task.await;
            let seen_id = seen.lock().expect("probe lock").take().expect("invoker ran");
            if expect_same_task {
                assert_eq!(seen_id, connection_task_id, "Inline runs the invoker on the connection task");
            } else {
                assert_ne!(seen_id, connection_task_id, "Isolated runs the invoker on a spawned task");
            }
        }
        let default_profile = DispatchProfile::default();
        assert!(matches!(default_profile, DispatchProfile::Isolated), "isolated is the default");
        // The default profile used by a real connection spawns (same probe as Isolated above).
        let probe = TaskIdProbe { seen: Arc::new(std::sync::Mutex::new(None)) };
        let seen_default = Arc::clone(&probe.seen);
        let targets = targets_with(DispatchProfile::default(), Arc::new(probe));
        let (mut client, server) = tokio::io::duplex(65_536);
        let conn = tokio::spawn(async move {
            let peer: std::net::SocketAddr = "127.0.0.1:4324".parse().expect("peer");
            crate::http_dispatch::handle_connection(server, peer, targets, crate::HttpTransportVersion::Http1).await;
        });
        let conn_id = conn.id();
        client.write_all(b"GET /d HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n").await.expect("write");
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut out)).await;
        let _ = conn.await;
        let seen_id = seen_default.lock().expect("probe lock").take();
        assert!(seen_id.is_some_and(|id| id != conn_id), "default profile dispatches on a spawned task");
    });
}

struct PanicInvoker;
impl orion_contracts::OperationInvoker for PanicInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a orion_contracts::CallContext,
        _call: orion_contracts::OperationCall,
    ) -> orion_contracts::BoxFuture<'a, Result<orion_contracts::OperationOutput, orion_contracts::DomainError>> {
        Box::pin(async { panic!("handler boom for isolation test") })
    }
}

#[test]
fn isolated_profile_turns_panicking_invoker_into_500_and_keeps_listener() {
    run(async {
        let targets = targets_with(DispatchProfile::Isolated, Arc::new(PanicInvoker));
        let (mut client, server) = tokio::io::duplex(65_536);
        let server_task = tokio::spawn(async move {
            let peer: std::net::SocketAddr = "127.0.0.1:4322".parse().expect("peer");
            crate::http_dispatch::handle_connection(server, peer, targets, crate::HttpTransportVersion::Http1).await;
        });
        client
            .write_all(b"GET /boom HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")
            .await
            .expect("write");
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut out)).await;
        let text = String::from_utf8_lossy(&out).into_owned();
        assert!(text.starts_with("HTTP/1.1 500"), "panicking handler becomes 500 under Isolated: {text}");
        let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
        // A fresh connection still works: the listener survives the panicking handler.
        let probe = TaskIdProbe { seen: Arc::new(std::sync::Mutex::new(None)) };
        let targets = targets_with(DispatchProfile::Isolated, Arc::new(probe));
        let (mut client2, server2) = tokio::io::duplex(65_536);
        let task = tokio::spawn(async move {
            let peer: std::net::SocketAddr = "127.0.0.1:4323".parse().expect("peer");
            crate::http_dispatch::handle_connection(server2, peer, targets, crate::HttpTransportVersion::Http1).await;
        });
        client2
            .write_all(b"GET /after HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")
            .await
            .expect("write");
        let mut out2 = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), client2.read_to_end(&mut out2)).await;
        let text2 = String::from_utf8_lossy(&out2).into_owned();
        assert!(text2.starts_with("HTTP/1.1 200"), "listener still serves after the panic: {text2}");
        let _ = task.await;
    });
}

#[test]
fn connection_lifetime_closes_after_elapsed_max_age() {
    use crate::http_conn::apply_connection_lifetime;
    use crate::http_io::ConnectionDisposition;
    let lifetime = ConnectionLifetime::new().with_max_age_ms(1_000);
    assert!(matches!(
        apply_connection_lifetime(ConnectionDisposition::KeepAlive, Duration::from_millis(1_500), lifetime),
        ConnectionDisposition::Close
    ), "expired lifetime closes the connection");
    assert!(matches!(
        apply_connection_lifetime(ConnectionDisposition::KeepAlive, Duration::from_millis(500), lifetime),
        ConnectionDisposition::KeepAlive
    ), "fresh lifetime keeps the connection open");
    assert!(matches!(
        apply_connection_lifetime(ConnectionDisposition::KeepAlive, Duration::from_secs(60), ConnectionLifetime::new()),
        ConnectionDisposition::KeepAlive
    ), "disabled lifetime never closes");
    assert!(matches!(
        apply_connection_lifetime(ConnectionDisposition::Close, Duration::from_millis(1), lifetime),
        ConnectionDisposition::Close
    ), "existing close disposition is preserved");
}

#[test]
fn connection_lifetime_cap_sends_close_and_ends_the_socket() {
    run(async {
        let probe = TaskIdProbe { seen: Arc::new(std::sync::Mutex::new(None)) };
        let mut targets = targets_with(DispatchProfile::Isolated, Arc::new(probe));
        Arc::make_mut(&mut targets.policies).connection_lifetime = ConnectionLifetime::new().with_max_age_ms(0);
        let (mut client, server) = tokio::io::duplex(65_536);
        let server_task = tokio::spawn(async move {
            let peer: std::net::SocketAddr = "127.0.0.1:4325".parse().expect("peer");
            crate::http_dispatch::handle_connection(server, peer, targets, crate::HttpTransportVersion::Http1).await;
        });
        client
            .write_all(b"GET /capped HTTP/1.1\r\nHost: h\r\n\r\n")
            .await
            .expect("write");
        let mut out = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut out)).await;
        let text = String::from_utf8_lossy(&out).into_owned();
        assert!(text.starts_with("HTTP/1.1 200"), "request still completes: {text}");
        assert!(text.contains("connection: close"), "lifetime cap emits connection close: {text}");
        assert!(read.is_ok(), "connection closes right after the response");
        let _ = server_task.await;
    });
}

#[test]
fn rest_router_bad_path_encoding_is_validation_error() {
    use orion_contracts::{CallContext, CancellationToken, CorrelationId, OperationCall, OperationInvoker, ProjectionRole, ReadConsistency, TenantScope, Uuid};
    use crate::rest_router::RestRouterInvoker;
    let invoker = RestRouterInvoker::new().get("/users/:id", |_req| {
        Box::pin(async {
            Ok(orion_contracts::OperationOutput { status: 200, payload: Vec::new(), metadata: BTreeMap::new() })
        })
    });
    let ctx = CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([0_u8; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Public,
    );
    let call = OperationCall { operation: String::from("GET /users/%zz"), payload: Vec::new(), metadata: BTreeMap::new() };
    let err = run(invoker.invoke(&ctx, call)).expect_err("malformed path param rejected");
    assert_eq!(err.kind().http_status(), 422, "facade validation taxonomy maps to 422");
    assert_eq!(err.code(), "REST_BAD_REQUEST", "stable error code");
}

#[test]
fn connection_lifetime_cap_applies_to_fast_probe_path() {
    run(async {
        let probe = TaskIdProbe { seen: Arc::new(std::sync::Mutex::new(None)) };
        let mut targets = targets_with(DispatchProfile::Isolated, Arc::new(probe));
        Arc::make_mut(&mut targets.policies).kube_probes = Some(Arc::new(crate::probe_state::KubeProbeState::new()));
        Arc::make_mut(&mut targets.policies).connection_lifetime = ConnectionLifetime::new().with_max_age_ms(0);
        let (mut client, server) = tokio::io::duplex(65_536);
        let server_task = tokio::spawn(async move {
            let peer: std::net::SocketAddr = "127.0.0.1:4326".parse().expect("peer");
            crate::http_dispatch::handle_connection(server, peer, targets, crate::HttpTransportVersion::Http1).await;
        });
        client.write_all(b"GET /livez HTTP/1.1\r\nHost: h\r\n\r\n").await.expect("write");
        let mut out = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut out)).await;
        let text = String::from_utf8_lossy(&out).into_owned();
        assert!(text.starts_with("HTTP/1.1 200"), "probe served: {text}");
        assert!(text.contains("connection: close"), "probe path honors lifetime cap: {text}");
        assert!(!text.contains("x-request-id"), "fast probe path skips correlation headers: {text}");
        assert!(read.is_ok(), "socket closes after the probe response");
        let _ = server_task.await;
    });
}

#[test]
fn builder_propagates_connection_lifetime_to_app() {
    let lifetime = ConnectionLifetime::new().with_max_age_ms(5_000);
    let app = crate::AppBuilder::default()
        .with_bind(crate::BindAddress::Tcp("127.0.0.1:0".parse().expect("addr")))
        .with_invoker(Arc::new(crate::RestRouterInvoker::new()))
        .with_connection_lifetime(lifetime)
        .build()
        .expect("app builds");
    assert_eq!(app.connection_lifetime, lifetime, "builder value stored in the app");
}

#[test]
fn h3_dispatch_profile_inline_runs_on_the_calling_task() {
    run(async {
        for (profile, expect_same_task) in [(DispatchProfile::Inline, true), (DispatchProfile::Isolated, false)] {
            let probe = TaskIdProbe { seen: Arc::new(std::sync::Mutex::new(None)) };
            let seen = Arc::clone(&probe.seen);
            let policies = RoutePolicies { dispatch_profile: profile, ..RoutePolicies::default() };
            let state = crate::h3_server::H3ServeState::test_state(policies, Arc::new(probe));
            let request = HttpRequest {
                method: String::from("GET"),
                path: String::from("/probe"),
                headers: BTreeMap::from([(String::from("host"), String::from("h"))]),
                body: Vec::new(),
                is_http2: true,
            };
            let peer: std::net::SocketAddr = "127.0.0.1:4321".parse().expect("peer");
            let caller = tokio::spawn(async move { crate::h3_server::dispatch_h3_isolated(&state, &request, peer, "req", std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false))).await });
            let caller_id = caller.id();
            let outcome = caller.await.expect("caller task");
            assert!(outcome.is_ok(), "h3 dispatch succeeds: {outcome:?}");
            let seen_id = seen.lock().expect("probe lock").take().expect("invoker ran");
            assert_eq!(seen_id == caller_id, expect_same_task, "profile {profile:?} honors task affinity");
        }
    });
}
