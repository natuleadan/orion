//! Remote JWKS rotation and OAuth introspection over loopback servers.

use std::io::{Read as _, Write as _};
use std::sync::{Arc, Mutex};

use orion_auth::{Introspection, JwksProvider, OAuthIntrospector};

use orion_facade::{RemoteJwksProvider, RemoteOAuthIntrospector};
use orion_facade::{ClientTarget, ClientTlsConfig, OutboundHttpClient};

fn loopback_client() -> Arc<OutboundHttpClient> {
    Arc::new(OutboundHttpClient::new(
        orion_security::SsrfPolicy {
            allow_plain_http: true,
            allow_loopback: true,
            allow_private_ips: true,
        },
        ClientTlsConfig::default(),
    ))
}

fn http_response(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
    .into_bytes()
}

/// Serves queued responses in order, repeating the last; captures requests.
fn serve_queue(
    responses: Vec<Vec<u8>>,
    requests: usize,
) -> (u16, Arc<Mutex<Vec<String>>>, std::thread::JoinHandle<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_writer = Arc::clone(&captured);
    let handle = std::thread::spawn(move || {
        for index in 0..requests {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut received: Vec<u8> = Vec::new();
            let mut chunk = [0_u8; 1024];
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(count) => received.extend_from_slice(&chunk[..count]),
                }
                if received.windows(4).any(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&received).to_lowercase();
                    let wanted = head
                        .split("content-length:")
                        .nth(1)
                        .and_then(|rest| rest.split("\r\n").next())
                        .and_then(|value| value.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    let header_end =
                        received.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(0) + 4;
                    if received.len() >= header_end + wanted {
                        break;
                    }
                }
            }
            captured_writer
                .lock()
                .expect("captured lock")
                .push(String::from_utf8_lossy(&received).into_owned());
            let response =
                &responses[index.min(responses.len() - 1)];
            let _ = stream.write_all(response);
        }
    });
    (port, captured, handle)
}

#[test]
fn jwks_provider_rotates_kid_on_miss_and_expires() {
    let jwks_v1 = http_response(
        r#"{"keys":[{"kid":"k1","kty":"oct","k":"a2V5MQ"}]}"#,
    );
    let jwks_v2 = http_response(
        r#"{"keys":[{"kid":"k2","kty":"oct","k":"a2V5Mg"}]}"#,
    );
    let (port, captured, server) = serve_queue(vec![jwks_v1, jwks_v2], 4);
    let provider = RemoteJwksProvider::new(
        loopback_client(),
        format!("http://127.0.0.1:{port}/jwks"),
        60_000,
    );

    assert_eq!(provider.key_for("k1", 1_000).expect("k1 resolves"), b"key1");
    assert_eq!(provider.key_for("k1", 2_000).expect("k1 cached"), b"key1");
    assert_eq!(captured.lock().expect("captured").len(), 1, "second resolve hits cache");

    assert_eq!(provider.key_for("k2", 3_000).expect("rotated kid resolves"), b"key2", "unknown kid refreshes");
    assert_eq!(
        provider.key_for("k1", 4_000),
        Err(orion_auth::AccessFailure::Unauthorized),
        "rotated-out kid denied after refresh"
    );
    assert_eq!(
        provider.key_for("k2", 64_000).expect("expired entry refreshes"),
        b"key2",
        "entry expiring at 64000 refreshes on the boundary"
    );
    assert_eq!(captured.lock().expect("captured").len(), 4, "expiry triggered exactly one more fetch");
    server.join().expect("server finished");
}

#[test]
fn jwks_provider_unknown_kid_and_down_remote_never_leak() {
    let jwks = http_response(r#"{"keys":[{"kid":"k1","kty":"oct","k":"a2V5MQ"}]}"#);
    let (port, _captured, server) = serve_queue(vec![jwks], 1);
    let provider = RemoteJwksProvider::new(
        loopback_client(),
        format!("http://127.0.0.1:{port}/jwks"),
        60_000,
    );
    assert_eq!(
        provider.key_for("ghost", 0),
        Err(orion_auth::AccessFailure::Unauthorized),
        "unknown kid is anti-oracle Unauthorized"
    );
    server.join().expect("server finished");

    let dead = RemoteJwksProvider::new(
        loopback_client(),
        "http://127.0.0.1:1/jwks",
        60_000,
    );
    assert_eq!(
        dead.key_for("k1", 0),
        Err(orion_auth::AccessFailure::Unauthorized),
        "transport failure collapses to Unauthorized"
    );
}

#[test]
fn remote_introspection_posts_form_and_parses_answer() {
    let active = http_response(r#"{"active":true,"sub":"alice","exp":2000000000}"#);
    let inactive = http_response(r#"{"active":false}"#);
    let (port, captured, server) = serve_queue(vec![active.clone(), inactive, active], 3);
    let introspector = RemoteOAuthIntrospector::new(
        loopback_client(),
        format!("http://127.0.0.1:{port}/introspect"),
        Some(String::from("Basic dGVzdDp0ZXN0")),
    );

    let answer = introspector.introspect("tok123", 1_000).expect("active answer");
    assert_eq!(
        answer,
        Introspection { active: true, sub: String::from("alice"), expires_at_ms: 2_000_000_000_000 }
    );
    let requests = captured.lock().expect("captured").clone();
    assert!(requests[0].starts_with("POST /introspect"), "form POST used: {}", requests[0]);
    assert!(requests[0].ends_with("token=tok123"), "token form field sent: {}", requests[0]);
    assert!(
        requests[0].to_lowercase().contains("authorization: basic "),
        "authorization header forwarded"
    );

    let dead = introspector.introspect("tok123", 2_000).expect("inactive answer");
    assert!(!dead.active, "inactive answer parsed");

    assert_eq!(
        introspector.introspect("bad token", 3_000),
        Err(orion_auth::AccessFailure::Unauthorized),
        "malformed token rejected before transport"
    );
    assert_eq!(
        captured.lock().expect("captured").len(),
        2,
        "malformed token caused no transport request"
    );

    let again = introspector.introspect("tok123", 4_000).expect("third answer serves");
    assert!(again.active, "server still reachable after malformed attempt");
    server.join().expect("server finished");
}

#[test]
fn crlf_authorization_never_reaches_transport() {
    let active = http_response(r#"{"active":true,"sub":"alice","exp":2000000000}"#);
    let (port, captured, server) = serve_queue(vec![active], 0);
    let introspector = RemoteOAuthIntrospector::new(
        loopback_client(),
        format!("http://127.0.0.1:{port}/introspect"),
        Some(String::from("Basic x\r\nInjected: 1")),
    );
    assert_eq!(
        introspector.introspect("tok123", 1_000),
        Err(orion_auth::AccessFailure::Unauthorized),
        "CRLF in Authorization collapses to Unauthorized"
    );
    assert!(
        captured.lock().expect("captured").is_empty(),
        "no request was sent with the poisoned header"
    );
    server.join().expect("server finished");
}

#[test]
fn fetch_method_rejects_crlf_headers_before_connect() {
    
    let client = loopback_client();
    let err = client
        .fetch_method(
            &ClientTarget::Url(String::from("http://127.0.0.1:1/x")),
            "POST",
            b"",
            &[(String::from("X-Bad\r\nInjected"), String::from("v"))],
            1024,
            1000,
        )
        .expect_err("CRLF header name rejected");
    assert_eq!(err.code(), "FACADE_HEADER_INVALID");
    let declared = client
        .fetch_method(
            &ClientTarget::Url(String::from("http://127.0.0.1:1/x")),
            "POST",
            b"abc",
            &[(String::from("Content-Length"), String::from("99"))],
            1024,
            1000,
        )
        .expect_err("mismatched declared length rejected");
    assert_eq!(declared.code(), "FACADE_HEADER_INVALID");
}

#[test]
fn concurrent_misses_coalesce_to_one_refresh() {
    let jwks = http_response(r#"{"keys":[{"kid":"k1","kty":"oct","k":"a2V5MQ"}]}"#);
    let (port, captured, server) = serve_queue(vec![jwks], 1);
    let provider = Arc::new(RemoteJwksProvider::new(
        loopback_client(),
        format!("http://127.0.0.1:{port}/jwks"),
        60_000,
    ));
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let provider = Arc::clone(&provider);
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            provider.key_for("k1", 1_000)
        }));
    }
    for handle in handles {
        assert_eq!(handle.join().expect("thread joined"), Ok(b"key1".to_vec()));
    }
    assert_eq!(
        captured.lock().expect("captured").len(),
        1,
        "concurrent misses coalesced onto one fetch"
    );
    server.join().expect("server finished");
}

#[test]
fn hostile_jwks_entries_are_skipped_and_duplicates_first_win() {
    let mixed = http_response(
        r#"{"keys":[
            {"kid":"rsa1","kty":"RSA","n":"a2V5MQ"},
            {"kid":"k2","kty":"oct","k":"a2V5Mg"},
            {"kid":"k2","kty":"oct","k":"ZHVwbGljYXRl"},
            {"kid":"bad1","kty":"RSA"},
            {"kid":"bad2","kty":"oct","k":123},
            {"kid":"bad3","kty":"oct","k":"!!!"},
            {"kid":"bad4","kty":"EC","x":"a2V5MQ"},
            {"kid":"","kty":"oct","k":"a2V5MQ"},
            {"kid":"bad5","kty":"oct","k":""}
        ]}"#,
    );
    let (port, _captured, server) = serve_queue(vec![mixed], 7);
    let provider = RemoteJwksProvider::new(
        loopback_client(),
        format!("http://127.0.0.1:{port}/jwks"),
        60_000,
    );
    assert_eq!(
        provider.key_for("rsa1", 0).expect("valid RSA entry resolves"),
        b"key1",
        "RSA modulus bytes returned"
    );
    assert_eq!(
        provider.key_for("k2", 0).expect("oct entry resolves"),
        b"key2",
        "first duplicate kid wins"
    );
    for garbage in ["bad1", "bad2", "bad3", "bad4", "", "bad5"] {
        assert_eq!(
            provider.key_for(garbage, 0),
            Err(orion_auth::AccessFailure::Unauthorized),
            "garbage entry {garbage:?} never resolves"
        );
    }
    server.join().expect("server finished");
}

#[test]
fn jwks_provider_with_zero_ttl_fetches_every_call_without_failing() {
    let jwks_v1 = http_response(r#"{"keys":[{"kid":"k1","kty":"oct","k":"a2V5MQ"}]}"#);
    let jwks_v2 = http_response(r#"{"keys":[{"kid":"k1","kty":"oct","k":"a2V5Mg"}]}"#);
    let (port, captured, server) = serve_queue(vec![jwks_v1, jwks_v2], 2);
    let provider = RemoteJwksProvider::new(
        loopback_client(),
        format!("http://127.0.0.1:{port}/jwks"),
        0,
    );
    assert_eq!(provider.key_for("k1", 5_000).expect("first uncached fetch"), b"key1");
    assert_eq!(provider.key_for("k1", 5_000).expect("second uncached fetch"), b"key2");
    assert_eq!(captured.lock().expect("captured").len(), 2, "ttl=0 fetches on every lookup");
    server.join().expect("server finished");
}

#[test]
fn oauth2_authorization_code_pkce_loopback_roundtrip() {
    use std::collections::BTreeMap;
    use orion_contracts::{
        CallContext, CancellationToken, CorrelationId, OperationCall, OutboundHttpPort,
        ProjectionRole, ReadConsistency, TenantScope,
    };

    fn sha256_b64url(verifier: &str) -> String {
        orion_auth::pkce_s256_challenge(verifier)
    }

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let expected_challenge = sha256_b64url(verifier);

    let auth_ok = http_response(r#"{"code":"auth-code-1","state":"st-9"}"#);
    let token_ok = http_response(r#"{"access_token":"tok-pkce-ok","token_type":"Bearer"}"#);
    let err_body = r#"{"error":"invalid_grant"}"#;
    let token_bad = format!(
        "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err_body}",
        err_body.len()
    )
    .into_bytes();

    let (port, captured, server) = serve_queue(vec![auth_ok, token_ok, token_bad], 3);
    let client = loopback_client();
    let ctx = CallContext::new(
        TenantScope::Global,
        CorrelationId::default(),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Public,
    );
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
    rt.block_on(async {
        let auth_out = client
            .send(
                &ctx,
                OperationCall {
                    operation: format!(
                        "http://127.0.0.1:{port}/authorize?response_type=code&code_challenge={expected_challenge}&code_challenge_method=S256&state=st-9"
                    ),
                    payload: Vec::new(),
                    metadata: BTreeMap::new(),
                },
            )
            .await
            .expect("authorize");
        assert_eq!(auth_out.status, 200);
        assert!(String::from_utf8_lossy(&auth_out.payload).contains("auth-code-1"));

        let tok_ok = client
            .send(
                &ctx,
                OperationCall {
                    operation: format!("http://127.0.0.1:{port}/token"),
                    payload: format!("grant_type=authorization_code&code=auth-code-1&code_verifier={verifier}").into_bytes(),
                    metadata: BTreeMap::new(),
                },
            )
            .await
            .expect("token ok");
        assert_eq!(tok_ok.status, 200);
        assert!(String::from_utf8_lossy(&tok_ok.payload).contains("tok-pkce-ok"));

        let tok_bad = client
            .send(
                &ctx,
                OperationCall {
                    operation: format!("http://127.0.0.1:{port}/token"),
                    payload: b"grant_type=authorization_code&code=auth-code-1&code_verifier=tampered-verifier".to_vec(),
                    metadata: BTreeMap::new(),
                },
            )
            .await
            .expect("token bad");
        assert_eq!(tok_bad.status, 401);
    });
    server.join().expect("server finished");
    let reqs = captured.lock().expect("captured");
    assert_eq!(reqs.len(), 3);
    assert!(reqs[0].contains(&format!("code_challenge={expected_challenge}")), "{}", reqs[0]);
    assert!(reqs[1].contains(&format!("code_verifier={verifier}")), "{}", reqs[1]);
    assert_eq!(sha256_b64url(verifier), expected_challenge);
    assert_ne!(sha256_b64url("tampered-verifier"), expected_challenge);
}

#[test]
fn jwks_fetch_caps_are_caller_supplied() {
    let jwks = http_response(r#"{"keys":[{"kid":"k1","kty":"oct","k":"a2V5MQ"}]}"#);
    let (port, _captured, server) = serve_queue(vec![jwks], 2);
    let url = format!("http://127.0.0.1:{port}/jwks");
    let capped = RemoteJwksProvider::new(loopback_client(), url.clone(), 60_000).with_fetch_limits(16, 10_000);
    assert_eq!(capped.key_for("k1", 1_000), Err(orion_auth::AccessFailure::Unauthorized), "document over the chosen byte cap refused");
    let roomy = RemoteJwksProvider::new(loopback_client(), url, 60_000).with_fetch_limits(1_048_576, 10_000);
    assert_eq!(roomy.key_for("k1", 1_000).expect("same document under a raised cap"), b"key1");
    server.join().expect("server finished");
}
