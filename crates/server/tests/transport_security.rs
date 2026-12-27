//! Transport security: SSRF policy, TLS, CORS, CSP, headers, redirects, and CSRF enforcement.

use std::collections::{BTreeMap, VecDeque};
use orion_contracts::test_util::Xoshiro256StarStar;
use orion_contracts::{CancellationToken, BoxFuture, CallContext, CorrelationId, Decimal, DomainError, ErrorKind, OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid, OutboundHttpPort};
use orion_client::{ClientTarget, ClientTlsConfig, OutboundHttpClient}; use orion_mux::UdsPeerPolicy; use orion_server::{ReloadOutcome, Reloadable, RoutePolicy, Pipeline, PipelineRequest, CsrfEnforcement, UnixBindingSupport, binding_support, Backoff, DispatchOutcome, RetryClass, WebhookDispatcher, classify_status};
use orion_resilience::RetryPolicy;
use orion_security::{SsrfPolicy, AuthTransport, CsrfBody, CsrfContext, CorsPolicy, CredentialsMode, SecurityError, SecurityHeadersPolicy, verify_csrf_request, AllowedHosts, CorsOutcome, ProxyTrust, nonce_from_entropy, strip_untrusted_headers, fuzz_parse_ssrf, HeaderSanitize, canonicalize_path, reject_bidi};
use std::future::Future;
use std::sync::Mutex;
use orion_server::route_policies::RouteTable;
use orion_transport_rest::redirect::{RedirectStatus, RedirectTable};
use orion_transport_rest::tls_reload::ReloadableTlsAcceptor;
use orion_transport_rest::{ServerTlsConfig, TlsMinVersion};
use orion_server::header_sanitize::sanitize_inbound_headers;

#[derive(Debug)] struct Echo;

impl OperationInvoker for Echo { fn invoke<'a>(&'a self, _: &'a CallContext, call: OperationCall) -> BoxFuture<'a, Result<OperationOutput, DomainError>> { Box::pin(async move { Ok(OperationOutput { status: 200, payload: call.payload, metadata: BTreeMap::new() }) }) } }

fn run<F: Future<Output = ()>>(f: F) { tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime").block_on(f) }

fn ctx() -> CallContext { CallContext::new(TenantScope::Global, CorrelationId::default(), CancellationToken::new(), ReadConsistency::Primary, ProjectionRole::Authenticated) }

fn block_on<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime").block_on(future)
}

fn block_on_second<F: Future>(f: F) -> F::Output { tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime").block_on(f) }

fn ctx_second() -> CallContext { CallContext::new(TenantScope::Global, CorrelationId::default(), CancellationToken::new(), ReadConsistency::Primary, ProjectionRole::Public) }

fn call() -> OperationCall { OperationCall { operation: String::from("webhook.deliver"), payload: b"payload".to_vec(), metadata: BTreeMap::new() } }

#[derive(Debug)] struct Scripted(Mutex<VecDeque<u16>>, Mutex<usize>);

impl OutboundHttpPort for Scripted { fn send<'a>(&'a self, _: &'a CallContext, _: OperationCall) -> BoxFuture<'a, Result<OperationOutput, DomainError>> { let status = self.0.lock().expect("queue").pop_front().unwrap_or(200); *self.1.lock().expect("count") += 1; Box::pin(async move { Ok(OperationOutput { status, payload: Vec::new(), metadata: BTreeMap::new() }) }) } }

#[derive(Debug)] struct NoWait;

impl Backoff for NoWait { fn wait(&self, _: u64) -> BoxFuture<'_, ()> { Box::pin(async {}) } }

#[test]
fn ssrf_policy_blocks_link_local_and_unix_target() {
    let internal = SsrfPolicy { allow_plain_http: true, allow_private_ips: true, allow_loopback: false };
    let imds: std::net::IpAddr = [169, 254, 169, 254].into(); let vlan: std::net::IpAddr = [10, 4, 5, 6].into();
    assert!(SsrfPolicy::default().validate_ip(imds).is_err(), "link-local blocked by default"); assert!(internal.validate_ip(imds).is_err(), "IMDS never allowed");
    assert!(internal.validate_ip(vlan).is_ok(), "private VLAN opt-in");
    let socket = ClientTarget::Unix("/run/orion.sock".into()); let client = OutboundHttpClient::new(internal, ClientTlsConfig::default());
    assert!(client.validate_target(&socket).is_err(), "unix target off by default");
    assert!(client.allow_unix_sockets().validate_target(&socket).is_ok(), "unix target opt-in");
}

#[test]
fn tls_config_hot_reload() {
    let live = Reloadable::new(ClientTlsConfig::default(), 1_000);
    let next = ClientTlsConfig { client_cert_pem: None, client_key_pem: None, ca_pem: Some(vec![1, 2, 3]), spki_pins: None };
    assert_eq!(live.apply_at(1_000, |_| Ok(next)).expect("reload"), ReloadOutcome::Applied, "cutover applied");
    assert_eq!(live.get().ca_pem.as_deref(), Some(&[1_u8, 2, 3][..]), "pem is live");
    assert_eq!(live.apply_at(1_500, |_| Ok(ClientTlsConfig::default())).expect("coalesced"), ReloadOutcome::Coalesced, "burst coalesced");
    assert_eq!(live.get().ca_pem.as_deref(), Some(&[1_u8, 2, 3][..]), "no premature cutover");
}

#[test]
fn reloadable_tls_and_hsts_header() {
    let eph_dir = std::env::temp_dir().join(format!("orion-tls-ephemeral-{}", std::process::id()));
    std::fs::create_dir_all(&eph_dir).expect("ephemeral tls dir");
    let eph_config = eph_dir.join("openssl.cnf");
    std::fs::write(
        &eph_config,
        "[req]\ndistinguished_name = dn\nx509_extensions = v3_ext\nprompt = no\n[dn]\nCN = localhost\n[v3_ext]\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid:always\nbasicConstraints = CA:true\nkeyUsage = digitalSignature, keyEncipherment\nsubjectAltName = DNS:localhost, IP:127.0.0.1\n",
    )
    .expect("openssl config");
    let eph_key = eph_dir.join("key.pem");
    let eph_cert = eph_dir.join("cert.pem");
    let eph_output = std::process::Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", eph_key.to_str().expect("key path utf8"),
            "-out", eph_cert.to_str().expect("cert path utf8"),
            "-days", "1", "-nodes", "-config", eph_config.to_str().expect("config path utf8"),
        ])
        .output()
        .expect("openssl must be available for ephemeral test identity");
    assert!(
        eph_output.status.success(),
        "openssl identity generation failed: {}",
        String::from_utf8_lossy(&eph_output.stderr)
    );
    let config = ServerTlsConfig { cert_chain_pem: std::fs::read(&eph_cert).expect("cert"), private_key_pem: std::fs::read(&eph_key).expect("key"), client_ca_pem: None, min_tls_version: TlsMinVersion::default(), enable_early_data: false };
    let _ = std::fs::remove_dir_all(&eph_dir);
    let acceptor = ReloadableTlsAcceptor::new(&config).expect("acceptor"); let first = acceptor.acceptor(); acceptor.reload(&config).expect("reload"); assert_eq!(acceptor.reload_count(), 1);
    assert!(!std::ptr::eq(first.as_ref(), acceptor.acceptor().as_ref()), "cloned handles survive reload");
    let bad = ServerTlsConfig { cert_chain_pem: b"not a cert".to_vec(), ..config }; assert!(acceptor.reload(&bad).is_err()); assert_eq!(acceptor.reload_count(), 1);
    let headers = SecurityHeadersPolicy { hsts_preload: true, ..SecurityHeadersPolicy::default() }.render_headers();
    assert!(headers.iter().any(|(k, v)| k == "Strict-Transport-Security" && v.contains("max-age")));
}

#[test]
fn route_group_inherits_cors_csp_and_timeout() {
    let cors = CorsPolicy::new(["https://app.example"], CredentialsMode::Omit).expect("cors");
    let table = RouteTable::new().group("web", RoutePolicy::new().with_cors(cors).with_csp("default-src 'self'").with_timeout_ms(2_000)).route("/orders", "web");
    let (prefix, policy) = table.policy_for("/orders/:id").expect("group"); assert_eq!(prefix, "/orders"); assert!(policy.cors.is_some()); assert_eq!(policy.csp.as_deref(), Some("default-src 'self'")); assert_eq!(policy.timeout_ms, Some(2_000)); assert!(table.policy_for("/other").is_none());
    run(async { let mut pipeline = Pipeline::new().with_route_table(table); let c = ctx(); let op = OperationCall { operation: String::from("orders.read"), payload: Vec::new(), metadata: BTreeMap::new() }; let headers = BTreeMap::new();
        assert_eq!(pipeline.invoke(PipelineRequest::new(&c, &op, &Echo, &headers, "GET", "/orders/1")).await.expect("dispatch").status, 200); });
}

#[test]
fn redirect_table_rejects_open_redirects() {
    let mut table = RedirectTable::new(); table.insert("/old", RedirectStatus::MovedPermanently, "/new?next=1").expect("safe");
    let (status, headers, body) = table.response_for("/old").expect("rule"); assert_eq!(status, 301); assert_eq!(headers[0].1, "/new?next=1"); assert_eq!(body, b"");
    for target in ["//evil.example", "https://ok.example@evil.example", "javascript:alert(1)"] { assert!(table.insert("/bad", RedirectStatus::TemporaryRedirect, target).is_err(), "open redirect {target}"); }
    assert!(table.insert("/old", RedirectStatus::TemporaryRedirect, "/again").is_err()); assert_eq!(table.rule_for("/old").map(orion_transport_rest::redirect::RedirectRule::status), Some(RedirectStatus::MovedPermanently));
    assert!(SsrfPolicy::default().validate_url("https://evil.example/").is_ok());
}

#[test]
fn post_route_csrf_enforcement_is_explicit() {
    let table = RouteTable::new().group("hooks", RoutePolicy::new().with_csrf(CsrfEnforcement::Disabled)).route("/hooks", "hooks");
    assert_eq!(table.policy_for("/hooks/ingest").expect("hooks").1.csrf, CsrfEnforcement::Disabled);
    assert_eq!(RoutePolicy::new().csrf, CsrfEnforcement::Enforce);
    assert_eq!(verify_csrf_request(&CsrfContext::new("POST", AuthTransport::Cookie).with_body(CsrfBody::Json).with_content_type(Some("application/json"))), Err(SecurityError::CsrfRejected)); }

#[test]
fn inbound_header_sanitization_is_fail_closed() {
    let mut headers = vec![(String::from("Host"), String::from("api.example.test")), (String::from("X-Forwarded-Host"), String::from("evil.test"))];
    sanitize_inbound_headers(&mut headers, ProxyTrust::Untrusted).expect("sanitized");
    assert_eq!(headers.len(), 1);
    let mut hostile = vec![(String::from("Host"), String::from("ok\r\nX: 1"))];
    assert_eq!(sanitize_inbound_headers(&mut hostile, ProxyTrust::Trusted).unwrap_err().code(), "SEC_CRLF_INJECTION"); }

#[test]
fn cors_vary_origin_and_wildcard_bounds() {
    let policy = CorsPolicy::new(["https://*.example.test"], CredentialsMode::Omit).expect("cors");
    assert!(policy.response_headers("https://api.example.test").iter().any(|(k, v)| *k == "vary" && v == "Origin"));
    if let CorsOutcome::Allowed { headers, .. } = policy.evaluate_origin_rules("GET", Some("https://api.example.test"), &[]) { assert_eq!(headers, Vec::<String>::new()); } else { panic!("subdomain allowed"); }
    assert_eq!(policy.evaluate_origin_rules("GET", Some("https://example.test"), &[]), CorsOutcome::Denied); }

#[test]
fn csp_nonce_comes_from_injected_entropy() {
    let mut rng = Xoshiro256StarStar::from_seed(0x5eed_c5a0);
    let first = nonce_from_entropy(&mut rng);
    let second = nonce_from_entropy(&mut rng);
    assert_ne!(first, second); assert_eq!(first.len(), 22); }

#[test]
fn outbound_client_blocks_ssrf_with_neutral_audit() {
    let client = OutboundHttpClient::new(SsrfPolicy::default(), ClientTlsConfig::default());
    assert!(client.validate_target(&ClientTarget::Url(String::from("https://api.example.test/x"))).is_ok());
    assert!(client.validate_target(&ClientTarget::Url(String::from("http://127.0.0.1/"))).is_err());
    assert_eq!(client.audit_records().len(), 1); assert!(client.audit_head().is_some()); }

#[test]
fn unix_binding_and_peer_allowlist() {
    let expected = if cfg!(unix) {
        UnixBindingSupport::Supported
    } else {
        UnixBindingSupport::UnsupportedPlatform
    };
    assert_eq!(binding_support(), expected);
    let policy = UdsPeerPolicy::new([1000], [2000]);
    assert!(policy.authorize(&orion_contracts::PeerCredentials { uid: 1000, gid: 3000, pid: Some(7) }).is_ok());
    assert!(policy.authorize(&orion_contracts::PeerCredentials { uid: 4000, gid: 3000, pid: Some(8) }).is_err()); }

#[test]
fn private_network_header_is_fail_closed() {
    let p = CorsPolicy::new(["https://app.example.test"], CredentialsMode::Omit).expect("cors");
    assert_eq!(p.private_network_grant("https://app.example.test", Some("true")), Some(("access-control-allow-private-network", String::from("true"))));
    assert_eq!(p.private_network_grant("https://evil.test", Some("true")), None);
    assert_eq!(p.private_network_grant("https://app.example.test", None), None);
}

#[test]
fn cors_wildcard_admits_subdomains_but_not_the_apex() {
    let p = CorsPolicy::new(["https://*.example.test".to_owned()], CredentialsMode::Omit).expect("wildcard");
    let req = vec![String::from("content-type"), String::from("x-unlisted")];
    if let orion_security::CorsOutcome::Allowed { headers, .. } = p.evaluate_origin_rules("GET", Some("https://api.example.test"), &req) { assert_eq!(headers, vec![String::from("content-type")]); } else { panic!("subdomain allowed"); }
    for apex in ["https://example.test", "https://evil.example.test.attacker"] { assert_eq!(p.evaluate_origin_rules("GET", Some(apex), &req), orion_security::CorsOutcome::Denied); }
}

#[test]
fn preflight_omits_unlisted_headers_and_never_echoes_without_origin() {
    let p = CorsPolicy::new(["https://app.example.test"], CredentialsMode::Omit).expect("cors");
    assert_eq!(p.evaluate_origin_rules("OPTIONS", None, &[]), orion_security::CorsOutcome::MethodNotAllowed);
    assert_eq!(p.evaluate_origin_rules("GET", Some("https://app.example.test\r\nX-Injected: 1"), &[]), orion_security::CorsOutcome::Denied);
}

#[test]
fn security_headers_cover_api_and_reporting_profiles() {
    let p = SecurityHeadersPolicy { hsts_preload: true, reporting_endpoints: vec![(String::from("csp"), String::from("https://r.example.test/x"))], ..SecurityHeadersPolicy::default() };
    let h = p.render_headers();
    for name in ["X-Content-Type-Options", "X-Frame-Options", "Reporting-Endpoints"] { assert!(h.iter().any(|(k, _)| k == name), "{name} missing"); }
    assert!(h.iter().any(|(_, v)| v.contains("preload")));
    assert_eq!(SecurityHeadersPolicy::default().validate(), Vec::<&str>::new());
}

#[test]
fn csrf_json_check_and_route_exemption_are_exact() {
    use orion_security::{AuthTransport, CsrfBody, CsrfContext, verify_csrf_request};
    let t = "0123456789abcdef";
    let ctx = |content_type: Option<&'static str>| {
        CsrfContext::new("POST", AuthTransport::Cookie)
            .with_cookie_token(Some(t))
            .with_header_token(Some(t))
            .with_body(CsrfBody::Json)
            .with_content_type(content_type)
    };
    assert!(verify_csrf_request(&ctx(Some("application/json"))).is_ok());
    assert_eq!(verify_csrf_request(&ctx(Some("text/plain"))), Err(orion_security::SecurityError::CsrfRejected));
    let bare = CsrfContext::new("POST", AuthTransport::Cookie);
    assert_eq!(verify_csrf_request(&bare), Err(orion_security::SecurityError::CsrfRejected), "no self-exemption by route pattern");
}

#[test]
fn forwarded_headers_are_honored_only_behind_a_trusted_proxy() {
    let mut untrusted = vec![(String::from("X-Forwarded-For"), String::from("203.0.113.9")), (String::from("Accept"), String::from("application/json"))];
    strip_untrusted_headers(&mut untrusted, ProxyTrust::Untrusted);
    assert_eq!(untrusted, vec![(String::from("Accept"), String::from("application/json"))]);
    let mut trusted = vec![(String::from("X-Forwarded-For"), String::from("203.0.113.9"))];
    strip_untrusted_headers(&mut trusted, ProxyTrust::Trusted); assert_eq!(trusted.len(), 1);
}

#[test]
fn invalid_job_payload_is_rejected_before_callback_dispatch() {
    assert_eq!(SsrfPolicy::default().validate_url("http://169.254.169.254/latest/meta-data"), Err(orion_security::SecurityError::SsrfBlocked));
    orion_transport_rest::fuzz_parse_rest(b"op=run&op=drop");
    assert!(orion_transport_rest::parse_query_strict("op=run&op=drop").is_err(), "invalid payload rejected before dispatch");
}

#[test] fn ssrf_fuzz_rejects_private_targets() {
    let policy = SsrfPolicy::default(); assert!(policy.validate_url("http://127.0.0.1/secret").is_err(), "loopback rejected");
    assert!(policy.validate_url("http://192.168.1.10/secret").is_err(), "private network rejected"); assert!(policy.validate_url("https://api.example.com/v1").is_ok(), "public https allowed");
    let mut hostile = b"http://127.0.0.1:80/%00".to_vec(); hostile.extend_from_slice(&[0xff, 0xfe, 0x00]); fuzz_parse_ssrf(&hostile);
    let client = OutboundHttpClient::new(SsrfPolicy::default(), ClientTlsConfig { client_cert_pem: None, client_key_pem: None, ca_pem: None, spki_pins: None });
    let ctx = CallContext::new(TenantScope::Global, CorrelationId::default(), CancellationToken::new(), ReadConsistency::Primary, ProjectionRole::Public);
    let call = OperationCall { operation: String::from("http://127.0.0.1/secret"), payload: Vec::new(), metadata: BTreeMap::new() };
    let e = block_on(client.send(&ctx, call)).expect_err("ssrf rejected before transport");
    assert_eq!(e.kind(), ErrorKind::Forbidden, "ssrf is a pre-flight error"); }

#[test] fn webhook_retry_classification_and_bounded_retry() {
 assert_eq!(classify_status(429), RetryClass::Retryable, "429 retried"); assert_eq!(classify_status(503), RetryClass::Retryable, "5xx retried");
 assert_eq!(classify_status(404), RetryClass::Rejected, "4xx terminal"); let http = Scripted(Mutex::new(VecDeque::from([503_u16, 200])), Mutex::new(0));
 let dispatcher = WebhookDispatcher::new(&http, RetryPolicy::new(2, 10, 40), &NoWait); let outcome = block_on_second(dispatcher.dispatch(&ctx_second(), call())).expect("dispatch");
 assert_eq!((outcome.status(), outcome.attempts()), (200, 2), "transient failure recovers"); let dead = Scripted(Mutex::new(VecDeque::from([404_u16, 200])), Mutex::new(0));
 let rejected = block_on_second(WebhookDispatcher::new(&dead, RetryPolicy::new(2, 10, 40), &NoWait).dispatch(&ctx_second(), call())).expect("dispatch"); assert_eq!(rejected, DispatchOutcome::Rejected { status: 404, attempts: 1 }, "no retry for terminal 4xx");
}

#[test] fn value_properties_and_nat64_ssrf() {
 let u = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("uuid"); assert_eq!(Uuid::parse_str(&u.to_string()).expect("roundtrip"), u, "uuid roundtrip"); let ts = orion_contracts::Timestamp::new(1_700_000_000, 0).expect("timestamp");
 assert_eq!(orion_contracts::Timestamp::parse_rfc3339(&ts.to_string()).expect("parse"), ts, "timestamp roundtrip"); assert!(Decimal::new(i128::MIN, 2).expect("decimal").checked_neg().is_err(), "i128 min negation guarded");
 assert!(SsrfPolicy::default().validate_url("http://[64:ff9b::7f00:1]/").is_err(), "NAT64 loopback blocked");
}

#[test] fn security_headers_policy_renders_all_parts() {
 let headers = SecurityHeadersPolicy::default().render_headers(); assert!(headers.iter().any(|(k, v)| k == "X-Content-Type-Options" && v == "nosniff"), "nosniff emitted");
 assert!(headers.iter().any(|(k, v)| k == "X-Frame-Options" && v == "DENY"), "frame options emitted");
 let report = SecurityHeadersPolicy { csp: Some(String::from("default-src 'none'")), csp_report_only: true, ..SecurityHeadersPolicy::default() };
 assert!(report.render_headers().iter().any(|(k, _)| k == "Content-Security-Policy-Report-Only"), "report-only header emitted");
}

#[test] fn canonical_path_and_bidi_rejection() {
 assert_eq!(canonicalize_path("/a//./b/").expect("canonical"), "/a/b", "segments collapsed"); for bad in ["/a/../b", "/a/%252e%252e/x", "/a\\b", "/a\0b"] { assert!(canonicalize_path(bad).is_err(), "traversal path {bad:?} rejected"); }
 assert!(reject_bidi("a\u{202e}b").is_err(), "bidi override rejected"); assert!(HeaderSanitize::validate_location("/x\r\nLocation: //evil").is_err(), "crlf location rejected");
}

#[test] fn outbound_fetch_ssrf_preflight_and_location() {
 let client = orion_client::OutboundHttpClient::new(SsrfPolicy::default(), orion_client::ClientTlsConfig { client_cert_pem: None, client_key_pem: None, ca_pem: None, spki_pins: None });
 let err = client.fetch(&orion_client::ClientTarget::Url(String::from("http://127.0.0.1/secret")), 100, 10).expect_err("ssrf"); assert_eq!(err.kind(), ErrorKind::Forbidden, "private target refused before transport");
 assert!(client.validate_target(&orion_client::ClientTarget::Url(String::from("https://api.example.com/v1"))).is_ok(), "public target accepted");
 assert!(HeaderSanitize::validate_location("//evil.example").is_err(), "protocol-relative location rejected");
}

#[test] fn allowed_hosts_and_inbound_sanitization() {
 let hosts = AllowedHosts::new(["app.example", "*.example.com"]); assert!(hosts.validate("api.example.com:443").is_ok(), "wildcard host accepted"); assert!(hosts.validate("evil.test").is_err(), "unlisted host rejected");
 let mut headers = vec![(String::from("host"), String::from("app.example")), (String::from("x-forwarded-for"), String::from("1.2.3.4"))];
 assert!(sanitize_inbound_headers(&mut headers, ProxyTrust::Untrusted).is_ok(), "sanitized"); assert_eq!(headers.len(), 1, "forwarding header removed");
}

#[test] fn ssrf_desync_and_doctor_readiness() {
 let policy = SsrfPolicy::default(); assert!(policy.validate_url("http://127.0.0.1/").is_err(), "loopback blocked"); assert!(policy.validate_url("http://192.168.1.1/").is_err(), "private network blocked");
 assert!(HeaderSanitize::validate_location("/ok%0d%0aX: 1").is_err(), "encoded crlf desync blocked"); let healthy = orion_server::ProviderVitals::new(); healthy.record_construct();
 assert_eq!(block_on_second(orion_server::readiness_report(&[("db", &healthy)], 10)).0, 200, "doctor readiness healthy");
 // Exercises the linked public surface.
}

#[test]
fn raw_body_gunzip_max_bytes_and_json_body_compose() {
    use orion_server::extractors::{CallExtractor, JsonPayload};

    let json_bytes = br#"{"sku":"item-7","qty":2}"#;
    let compressed = orion_codec::gzip_compress(json_bytes);
    let inflated = orion_codec::gzip_decompress_bounded(&compressed, 64)
        .expect("gunzip within MaxBytes 64");

    let call = OperationCall {
        operation: String::from("POST /orders"),
        payload: inflated,
        metadata: BTreeMap::new(),
    };
    let headers = BTreeMap::from([(String::from("content-type"), String::from("application/json"))]);
    let c = ctx();
    assert_eq!(call.payload, json_bytes);
    let parsed = JsonPayload::extract_from_call(&c, &call, &headers).expect("JsonPayload");
    assert!(matches!(parsed.0, orion_codec::JsonValue::Object(_)));

    let err = orion_codec::gzip_decompress_bounded(&compressed, 12)
        .expect_err("gunzip over MaxBytes 12 must reject");
    assert_ne!(format!("{err:?}"), "");
}

#[test]
fn cors_preflight_headers_carry_full_vary_and_expose() {
    let policy = CorsPolicy::new(["https://app.example.test"], CredentialsMode::Omit)
        .expect("cors")
        .with_expose_headers(["x-page"]);
    assert!(policy.allows_method("HEAD"), "HEAD allowed by default");
    assert_eq!(policy.expose_headers(), ["x-page"]);
    let plain = policy.preflight_response_headers("https://app.example.test", None);
    assert!(plain.iter().any(|(k, v)| *k == "vary" && v == "Access-Control-Request-Method, Access-Control-Request-Headers, Origin"));
    assert!(plain.iter().any(|(k, v)| *k == "access-control-expose-headers" && v == "x-page"));
    let pna = policy.preflight_response_headers("https://app.example.test", Some("true"));
    assert!(pna.iter().any(|(k, v)| *k == "vary" && v.ends_with(", Access-Control-Request-Private-Network")));
}
