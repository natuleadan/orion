//! Behavioral integration tests for destroy hooks, child cancellation, transport error
//! conversions, canonical error codes, UDS peer credentials, and HTTPS SPKI pinning.

use orion_contracts::{DomainError, ErrorKind, error_codes};
use orion_transport_rest::RestError;
use orion_wire::WireError;

#[cfg(feature = "resilience")]
use std::collections::BTreeMap;
#[cfg(feature = "resilience")]
use std::io::{Read as _, Write as _};
#[cfg(feature = "resilience")]
use std::net::{SocketAddr, TcpListener, TcpStream};
#[cfg(feature = "resilience")]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(feature = "resilience")]
use std::sync::{Arc, Mutex};
#[cfg(feature = "resilience")]
use std::time::Duration;
#[cfg(feature = "resilience")]
use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, OperationCall, OperationInvoker, OperationOutput,
    PeerCredentials,
};
#[cfg(feature = "resilience")]
use orion_mux::mux::ProtocolMux;
#[cfg(feature = "resilience")]
use orion_server::pipeline::Pipeline;
#[cfg(feature = "resilience")]
use orion_server::request_hooks::dispatch_with_hooks;
#[cfg(feature = "resilience")]
use orion_server::route_policies::RoutePolicies;
#[cfg(feature = "resilience")]
use orion_mux::HttpRequest; use orion_server::{AppBuilder, BindAddress, HookEvent, ServerTimeouts, StartMode};
#[cfg(any(all(feature = "resilience", feature = "uds", unix), all(feature = "resilience", feature = "rest", feature = "tls")))]
use orion_server::ConnectionAdmission;
#[cfg(feature = "resilience")]
use orion_runtime::{HookRegistry, LifecycleEvent};

#[cfg(any(
    all(feature = "resilience", feature = "uds", unix),
    all(feature = "resilience", feature = "rest", feature = "tls")
))]
use orion_client::{ClientTarget, ClientTlsConfig, OutboundHttpClient};
#[cfg(any(
    all(feature = "resilience", feature = "uds", unix),
    all(feature = "resilience", feature = "rest", feature = "tls")
))]
use orion_security::SsrfPolicy;

#[cfg(feature = "resilience")]
#[derive(Debug)]
struct ControlledInvoker {
    started: Option<Arc<tokio::sync::Notify>>,
    hold_forever: bool,
    panic_on_path: Option<&'static str>,
    delay_on_path: Option<(&'static str, Duration)>,
    observed_ctx_token: Arc<Mutex<Option<CancellationToken>>>,
    observed_creds: Arc<Mutex<Option<PeerCredentials>>>,
    calls: Arc<AtomicUsize>,
    response_body: &'static [u8],
}

#[cfg(feature = "resilience")]
impl Default for ControlledInvoker {
    fn default() -> Self {
        Self {
            started: None,
            hold_forever: false,
            panic_on_path: None,
            delay_on_path: None,
            observed_ctx_token: Arc::new(Mutex::new(None)),
            observed_creds: Arc::new(Mutex::new(None)),
            calls: Arc::new(AtomicUsize::new(0)),
            response_body: b"ok",
        }
    }
}

#[cfg(feature = "resilience")]
impl OperationInvoker for ControlledInvoker {
    fn invoke<'a>(
        &'a self,
        ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        *self.observed_ctx_token.lock().expect("token lock") = Some(ctx.cancellation().clone());
        if let Some(creds) = ctx.peer_credentials() {
            *self.observed_creds.lock().expect("creds lock") = Some(creds);
        }
        if let Some(target) = self.panic_on_path {
            assert!(!call.operation.contains(target), "simulated panic");
        }
        let started = self.started.clone();
        let hold_forever = self.hold_forever;
        let delay = self.delay_on_path.and_then(|(s, d)| call.operation.contains(s).then_some(d));
        let payload = self.response_body.to_vec();
        Box::pin(async move {
            if let Some(notify) = started {
                notify.notify_one();
            }
            if hold_forever {
                std::future::pending::<()>().await;
            }
            if let Some(dur) = delay {
                tokio::time::sleep(dur).await;
            }
            Ok(OperationOutput { status: 200, payload, metadata: BTreeMap::new() })
        })
    }
}

#[cfg(feature = "resilience")]
fn collect_destroy_events(events: &Arc<Mutex<Vec<HookEvent>>>) -> HookRegistry {
    let mut registry = HookRegistry::new();
    for hook in [
        LifecycleEvent::ListenerReady,
        LifecycleEvent::RequestOpened,
        LifecycleEvent::RequestFaulted,
        LifecycleEvent::RequestClosed,
    ] {
        let sink = Arc::clone(events);
        registry.subscribe_event("hardening", hook, move |ev| {
            sink.lock().expect("events lock").push(ev.clone());
        });
    }
    registry
}

#[cfg(feature = "resilience")]
fn destroy_count_for(events: &[HookEvent], req_id: &str) -> usize {
    events.iter().filter(|e| *e.hook() == LifecycleEvent::RequestClosed && e.request_id() == Some(req_id)).count()
}

#[cfg(feature = "resilience")]
fn http_req(path: &str, req_id: &str) -> HttpRequest {
    let mut headers = BTreeMap::new();
    headers.insert(String::from("host"), String::from("localhost"));
    headers.insert(String::from("x-request-id"), String::from(req_id));
    HttpRequest { method: String::from("GET"), path: String::from(path), headers, body: Vec::new(), is_http2: false }
}

#[cfg(feature = "resilience")]
fn send_raw_http(addr: SocketAddr, req_wire: &str) -> String {
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        match TcpStream::connect(addr) {
            Ok(mut sock) => {
                sock.set_read_timeout(Some(Duration::from_secs(2))).expect("read timeout");
                sock.write_all(req_wire.as_bytes()).expect("write");
                let mut out = String::new();
                let _ = sock.read_to_string(&mut out);
                return out;
            }
            Err(_) if std::time::Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            Err(err) => panic!("failed to connect to {addr}: {err}"),
        }
    }
}

#[cfg(feature = "resilience")]
#[test]
fn request_destroy_guard_emits_once_on_completion_drop_panic_and_timeout() {
    let events: Arc<Mutex<Vec<HookEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let hooks = Arc::new(collect_destroy_events(&events));
    let mux = Arc::new(ProtocolMux::new());
    let peer: SocketAddr = "127.0.0.1:4100".parse().expect("peer");

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
    rt.block_on(async {
        let ok_invoker = ControlledInvoker::default();
        let res = dispatch_with_hooks(
            &mux, &ok_invoker, &Pipeline::new, &http_req("/ok", "destroy-ok"),
            peer, &RoutePolicies::default(), &CancellationToken::new(), Some(Arc::clone(&hooks)),
        ).await;
        assert_eq!(res.expect("normal ok").0, 200);

        let started = Arc::new(tokio::sync::Notify::new());
        let drop_invoker = ControlledInvoker { started: Some(Arc::clone(&started)), hold_forever: true, ..Default::default() };
        let req_drop = http_req("/hold", "destroy-drop");
        let token = CancellationToken::new();
        let policies = RoutePolicies::default();
        tokio::select! {
            _ = dispatch_with_hooks(
                &mux, &drop_invoker, &Pipeline::new, &req_drop,
                peer, &policies, &token, Some(Arc::clone(&hooks)),
            ) => panic!("held future should never resolve"),
            () = started.notified() => {}
        }
    });

    let listener = TcpListener::bind("127.0.0.1:0").expect("ephemeral");
    let addr = listener.local_addr().expect("addr");
    drop(listener);
    let cancel = CancellationToken::new();
    let srv_cancel = cancel.clone();
    let srv_hooks = Arc::clone(&hooks);
    let srv_mux = Arc::clone(&mux);
    let invoker = Arc::new(ControlledInvoker {
        panic_on_path: Some("panic"),
        delay_on_path: Some(("slow", Duration::from_millis(180))),
        ..Default::default()
    });
    let srv = std::thread::spawn(move || {
        let srv_rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("srv rt");
        let app = AppBuilder::new()
            .with_mode(StartMode::Serve)
            .with_bind(BindAddress::Tcp(addr))
            .with_invoker(invoker)
            .with_timeouts(ServerTimeouts {
                request_ms: 40,
                shutdown_drain_ms: 200,
                ..ServerTimeouts::default()
            })
            .with_hooks(srv_hooks)
            .with_cancellation(srv_cancel)
            .build()
            .expect("build");
        srv_rt.block_on(app.run())
    });

    let panic_resp = send_raw_http(addr, "GET /panic HTTP/1.1\r\nHost: localhost\r\nx-request-id: destroy-panic\r\nConnection: close\r\n\r\n");
    assert!(panic_resp.starts_with("HTTP/1.1 500"), "panic status: {panic_resp}");
    let slow_resp = send_raw_http(addr, "GET /slow HTTP/1.1\r\nHost: localhost\r\nx-request-id: destroy-timeout\r\nConnection: close\r\n\r\n");
    assert!(slow_resp.starts_with("HTTP/1.1 504"), "timeout status: {slow_resp}");

    cancel.cancel();
    srv.join().expect("join").expect("clean app run");
    let _ = srv_mux;
    let guard = events.lock().expect("events lock");
    assert_eq!(destroy_count_for(&guard, "destroy-ok"), 1);
    assert_eq!(destroy_count_for(&guard, "destroy-drop"), 1);
    assert_eq!(destroy_count_for(&guard, "destroy-panic"), 1);
    assert_eq!(destroy_count_for(&guard, "destroy-timeout"), 1);
}

#[cfg(feature = "resilience")]
#[test]
fn cancellation_child_propagates_parent_and_reaches_dispatch_context() {
    let root = CancellationToken::new();
    let child_a = root.child();
    let child_b = root.child();
    child_a.cancel();
    assert!(child_a.is_cancelled());
    assert!(!root.is_cancelled(), "cancelling child must not cancel parent");
    assert!(!child_b.is_cancelled(), "siblings stay independent");

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
    let invoker = ControlledInvoker::default();
    let mux = ProtocolMux::new();
    let peer: SocketAddr = "127.0.0.1:4101".parse().expect("peer");
    rt.block_on(async {
        let res = dispatch_with_hooks(
            &mux, &invoker, &Pipeline::new, &http_req("/ctx", "ctx-child"),
            peer, &RoutePolicies::default(), &root, None,
        ).await;
        assert_eq!(res.expect("ok").0, 200);
    });

    let ctx_token = invoker.observed_ctx_token.lock().expect("token lock").take().expect("ctx token");
    assert!(!ctx_token.is_cancelled());
    root.cancel();
    assert!(child_b.is_cancelled());
    assert!(ctx_token.is_cancelled(), "CallContext token must observe parent cancellation");
}

#[test]
fn error_codes_and_transport_conversions_cover_all_variants() {
    let kinds = [
        ErrorKind::InvalidInput, ErrorKind::PayloadTooLarge, ErrorKind::UnsupportedMediaType,
        ErrorKind::RequestTimeout, ErrorKind::Unauthorized, ErrorKind::Forbidden,
        ErrorKind::MethodNotAllowed, ErrorKind::NotFound, ErrorKind::AlreadyExists,
        ErrorKind::Conflict, ErrorKind::RateLimited, ErrorKind::Unavailable,
        ErrorKind::Timeout, ErrorKind::Cancelled, ErrorKind::Internal,
    ];
    for kind in kinds {
        let code = kind.default_code();
        assert_ne!(code, "");
        let err = DomainError::from_kind(kind, "details");
        assert_eq!(err.kind(), kind);
        assert_eq!(err.code(), code);
    }
    assert_eq!(orion_server::error_codes::PERMISSION_DENIED, error_codes::PERMISSION_DENIED);
    assert_eq!(ErrorKind::Conflict.default_code(), error_codes::CONFLICT);
    assert_eq!(DomainError::from(RestError::NotFound).kind(), ErrorKind::NotFound);
    assert_eq!(DomainError::from(RestError::GatewayTimeout).kind(), ErrorKind::Timeout);
    assert_eq!(DomainError::from(WireError::HmacMismatch).kind(), ErrorKind::Unauthorized);
    assert_eq!(DomainError::from(WireError::FrameTooLarge).kind(), ErrorKind::PayloadTooLarge);
}

#[cfg(any(all(feature = "resilience", feature = "uds", unix), all(feature = "resilience", feature = "rest", feature = "tls")))]
struct TempDirGuard(std::path::PathBuf);

#[cfg(any(all(feature = "resilience", feature = "uds", unix), all(feature = "resilience", feature = "rest", feature = "tls")))]
impl TempDirGuard {
    fn create(prefix: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("orion-hardening-{prefix}-{}-{seq}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        Self(dir)
    }
}

#[cfg(any(all(feature = "resilience", feature = "uds", unix), all(feature = "resilience", feature = "rest", feature = "tls")))]
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(all(feature = "resilience", feature = "uds", unix))]
#[test]
fn unix_socket_fetch_carries_real_peer_credentials() {
    use std::os::unix::fs::MetadataExt as _;

    let dir = TempDirGuard::create("uds");
    let sock_path = dir.0.join("daemon.sock");
    let ready = Arc::new(AtomicBool::new(false));
    let ready_flag = Arc::clone(&ready);
    let mut registry = HookRegistry::new();
    registry.subscribe("uds-ready", LifecycleEvent::ListenerReady, move |_| ready_flag.store(true, Ordering::SeqCst));

    let invoker = Arc::new(ControlledInvoker { response_body: b"uds-ok", ..Default::default() });
    let creds_slot = Arc::clone(&invoker.observed_creds);
    let calls_slot = Arc::clone(&invoker.calls);
    let cancel = CancellationToken::new();
    let srv_cancel = cancel.clone();
    let srv_sock = sock_path.clone();
    let srv = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
        rt.block_on(orion_server::uds_server::serve_http_unix(
            srv_sock, Arc::new(ProtocolMux::new()), invoker, Arc::new(Pipeline::new),
            Some(ConnectionAdmission::new(4, 1)), RoutePolicies::default(),
            srv_cancel, None, Some(Arc::new(registry)),
        ))
    });

    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while !ready.load(Ordering::SeqCst) {
        assert!(std::time::Instant::now() < deadline, "UDS listener failed to become ready");
        std::thread::sleep(Duration::from_millis(5));
    }

    let blocked = OutboundHttpClient::new(SsrfPolicy::default(), ClientTlsConfig::default());
    let blocked_err = blocked
        .fetch_method(&ClientTarget::Unix(sock_path.clone()), "GET", b"", &[], 4096, 2000)
        .expect_err("unix target requires explicit opt-in");
    assert_eq!(blocked_err.kind(), ErrorKind::Forbidden);
    assert_eq!(calls_slot.load(Ordering::SeqCst), 0);

    let allowed = blocked.allow_unix_sockets();
    assert_eq!(allowed.fetch_method(&ClientTarget::Unix(sock_path.clone()), "GET", b"", &[], 4096, 2000).expect("unix fetch_method"), b"uds-ok");
    assert_eq!(allowed.fetch_unix_method(&sock_path, "POST", "/peer-check", b"ping", &[], 4096, 2000).expect("unix fetch_unix_method"), b"uds-ok");

    let meta = std::fs::metadata(&sock_path).expect("socket metadata");
    let creds = creds_slot.lock().expect("creds lock").take().expect("UDS peer credentials on CallContext");
    assert_eq!((creds.uid, creds.gid), (meta.uid(), meta.gid()));
    assert_eq!(allowed.fetch_unix_method(&sock_path, "GET", "/bad#frag", b"", &[], 4096, 2000).expect_err("fragment").code(), "FACADE_INVALID_URL");
    assert_eq!(allowed.fetch_unix_method(&sock_path, "GET", "/ok", b"", &[(String::from("Host"), String::from("evil"))], 4096, 2000).expect_err("host").code(), "FACADE_HEADER_INVALID");
    assert_eq!(allowed.fetch_unix_method(&sock_path, "GET", "/ok", b"", &[], 4096, 0).expect_err("zero timeout").code(), "FACADE_INVALID_TIMEOUT");
    cancel.cancel();
    srv.join().expect("join").expect("clean uds shutdown");

    let framing_sock = dir.0.join("framing.sock");
    let framing_listener = std::os::unix::net::UnixListener::bind(&framing_sock).expect("raw uds");
    let framing_srv = std::thread::spawn(move || {
        for raw in [
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 20\r\nConnection: close\r\n\r\nabc".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n0\r\n\r\n".as_slice(),
        ] {
            let (mut s, _) = framing_listener.accept().expect("accept raw uds");
            let mut req_buf = [0_u8; 512];
            let _ = s.read(&mut req_buf);
            s.write_all(raw).expect("write raw uds");
        }
    });
    assert_eq!(allowed.fetch_unix_method(&framing_sock, "GET", "/trunc", b"", &[], 4096, 2000).expect_err("truncated").code(), "FACADE_TRUNCATED_RESPONSE");
    assert_eq!(allowed.fetch_unix_method(&framing_sock, "GET", "/chunk", b"", &[], 4096, 2000).expect_err("chunked").code(), "FACADE_UNSUPPORTED_TRANSFER_ENCODING");
    framing_srv.join().expect("framing srv");
}

#[cfg(all(feature = "resilience", feature = "rest", feature = "tls"))]
fn run_openssl(dir: &std::path::Path, args: &[&str]) -> Vec<u8> {
    let out = std::process::Command::new("openssl").current_dir(dir).args(args).output().expect("openssl");
    assert!(out.status.success(), "openssl {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    out.stdout
}

#[cfg(all(feature = "resilience", feature = "rest", feature = "tls"))]
fn generate_ephemeral_cert_and_pins(dir: &std::path::Path) -> (Vec<u8>, Vec<u8>, Vec<u8>, String, String, String) {
    std::fs::write(dir.join("ca.cnf"), "[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n[dn]\nCN=Test CA\n[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n").expect("ca cnf");
    run_openssl(dir, &["req", "-x509", "-newkey", "rsa:2048", "-keyout", "ca.key", "-out", "ca.crt", "-days", "1", "-nodes", "-config", "ca.cnf"]);
    std::fs::write(dir.join("srv.cnf"), "[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=localhost\n[v3_srv]\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n").expect("srv cnf");
    run_openssl(dir, &["req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "srv.key", "-out", "srv.csr", "-config", "srv.cnf"]);
    run_openssl(dir, &["x509", "-req", "-in", "srv.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-out", "srv.crt", "-days", "1", "-extensions", "v3_srv", "-extfile", "srv.cnf"]);
    let cert_der = run_openssl(dir, &["x509", "-in", "srv.crt", "-outform", "DER"]);
    let pub_pem = run_openssl(dir, &["x509", "-in", "srv.crt", "-pubkey", "-noout"]);
    std::fs::write(dir.join("pub.pem"), &pub_pem).expect("pub pem");
    let spki_der = run_openssl(dir, &["pkey", "-pubin", "-in", "pub.pem", "-outform", "DER"]);
    std::fs::write(dir.join("spki.der"), &spki_der).expect("spki der");
    let digest = run_openssl(dir, &["dgst", "-sha256", "-binary", "spki.der"]);
    std::fs::write(dir.join("spki.sha256"), &digest).expect("digest");
    let b64_raw = run_openssl(dir, &["base64", "-A", "-in", "spki.sha256"]);
    let b64_pin = format!("sha256/{}", String::from_utf8(b64_raw).expect("utf8"));
    (
        std::fs::read(dir.join("ca.crt")).expect("ca"),
        std::fs::read(dir.join("srv.crt")).expect("cert"),
        std::fs::read(dir.join("srv.key")).expect("key"),
        orion_crypto::spki_fingerprint(&cert_der),
        orion_crypto::spki_fingerprint(&spki_der),
        b64_pin,
    )
}

#[cfg(all(feature = "resilience", feature = "rest", feature = "tls"))]
#[test]
fn https_outbound_client_verifies_cert_and_extracted_spki_pins() {
    let dir = TempDirGuard::create("spki");
    let (ca_pem, cert_pem, key_pem, cert_pin, spki_pin, spki_b64_pin) = generate_ephemeral_cert_and_pins(&dir.0);
    let acceptor = orion_server::ReloadableTlsAcceptor::new(&orion_server::ServerTlsConfig {
        cert_chain_pem: cert_pem, private_key_pem: key_pem, client_ca_pem: None, min_tls_version: orion_server::TlsMinVersion::default(), enable_early_data: false,
    }).expect("tls acceptor");

    let listener = TcpListener::bind("127.0.0.1:0").expect("ephemeral");
    let addr = listener.local_addr().expect("addr");
    drop(listener);
    let ready = Arc::new(AtomicBool::new(false));
    let ready_flag = Arc::clone(&ready);
    let mut registry = HookRegistry::new();
    registry.subscribe("https-ready", LifecycleEvent::ListenerReady, move |_| ready_flag.store(true, Ordering::SeqCst));

    let invoker = Arc::new(ControlledInvoker { response_body: b"https-ok", ..Default::default() });
    let calls_slot = Arc::clone(&invoker.calls);
    let cancel = CancellationToken::new();
    let srv_cancel = cancel.clone();
    let srv = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
        rt.block_on(orion_server::serve_https(
            addr, acceptor, Arc::new(ProtocolMux::new()), invoker, Arc::new(Pipeline::new),
            Some(ConnectionAdmission::new(4, 1)), RoutePolicies::default(), srv_cancel, Some(Arc::new(registry)),
        ))
    });

    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while !ready.load(Ordering::SeqCst) {
        assert!(std::time::Instant::now() < deadline, "HTTPS server failed to become ready");
        std::thread::sleep(Duration::from_millis(5));
    }

    let ssrf = SsrfPolicy { allow_plain_http: false, allow_private_ips: true, allow_loopback: true };
    let target = ClientTarget::Url(format!("https://127.0.0.1:{}/pin-check", addr.port()));
    let wrong = OutboundHttpClient::new(ssrf, ClientTlsConfig {
         client_cert_pem: None, client_key_pem: None, ca_pem: Some(ca_pem.clone()),
        spki_pins: Some(orion_client::PinConfig { allowed_pins: vec![String::from("sha256/0000000000000000000000000000000000000000000=")] }),
    });
    let mismatch = wrong.fetch_method(&target, "GET", b"", &[], 4096, 3000).expect_err("wrong pin fails");
    assert_eq!((mismatch.kind(), mismatch.code()), (ErrorKind::Forbidden, "FACADE_SPKI_PIN_MISMATCH"));
    assert_eq!(calls_slot.load(Ordering::SeqCst), 0, "request must not reach invoker on mismatch");

    let cert_pinned = OutboundHttpClient::new(ssrf, ClientTlsConfig {
         client_cert_pem: None, client_key_pem: None, ca_pem: Some(ca_pem.clone()),
        spki_pins: Some(orion_client::PinConfig { allowed_pins: vec![cert_pin] }),
    });
    assert_eq!(cert_pinned.fetch_method(&target, "GET", b"", &[], 4096, 3000).expect("cert pin ok"), b"https-ok");
    assert_eq!(calls_slot.load(Ordering::SeqCst), 1);

    let spki_pinned = OutboundHttpClient::new(ssrf, ClientTlsConfig {
         client_cert_pem: None, client_key_pem: None, ca_pem: Some(ca_pem.clone()),
        spki_pins: Some(orion_client::PinConfig { allowed_pins: vec![spki_pin] }),
    });
    assert_eq!(spki_pinned.fetch_method(&target, "GET", b"", &[], 4096, 3000).expect("spki pin ok"), b"https-ok");
    assert_eq!(calls_slot.load(Ordering::SeqCst), 2);

    let b64_pinned = OutboundHttpClient::new(ssrf, ClientTlsConfig {
         client_cert_pem: None, client_key_pem: None, ca_pem: Some(ca_pem.clone()),
        spki_pins: Some(orion_client::PinConfig { allowed_pins: vec![spki_b64_pin] }),
    });
    assert_eq!(b64_pinned.fetch_method(&target, "GET", b"", &[], 4096, 3000).expect("base64 spki pin ok"), b"https-ok");
    assert_eq!(calls_slot.load(Ordering::SeqCst), 3);

    let empty_pins = OutboundHttpClient::new(ssrf, ClientTlsConfig {
         client_cert_pem: None, client_key_pem: None, ca_pem: Some(ca_pem),
        spki_pins: Some(orion_client::PinConfig { allowed_pins: Vec::new() }),
    });
    assert_eq!(empty_pins.fetch_method(&target, "GET", b"", &[], 4096, 3000).expect_err("empty allowlist").code(), "FACADE_SPKI_PIN_MISMATCH");
    assert_eq!(calls_slot.load(Ordering::SeqCst), 3);

    cancel.cancel();
    srv.join().expect("join").expect("clean https shutdown");
}
