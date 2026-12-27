//! Loopback tests for the blocking OAuth authorization-code exchange adapter.

#![cfg(feature = "auth")]

use std::io::{Read as _, Write as _};
use std::sync::{Arc, Mutex};

use orion_auth::{AccessFailure, GrantTokenSet, OAuthGrantConfig, PendingGrantStore};
use orion_client::{ClientTlsConfig, OutboundHttpClient};
use orion_contracts::EntropySource;
use orion_server::RemoteGrantExchanger;

struct CountingEntropy(u8);

impl EntropySource for CountingEntropy {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for byte in dest {
            self.0 = self.0.wrapping_add(1);
            *byte = self.0;
        }
    }
}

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

fn response(status: &str, body: &str, extra: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn serve_once(reply: Vec<u8>) -> (String, Arc<Mutex<Vec<String>>>, std::thread::JoinHandle<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&captured);
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        stream.set_read_timeout(Some(std::time::Duration::from_secs(2))).ok();
        let mut received = Vec::new();
        let mut chunk = [0_u8; 1024];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(count) => received.extend_from_slice(&chunk[..count]),
            }
            if let Some(split) = received.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&received[..split]).to_lowercase();
                let wanted = head
                    .split("content-length:")
                    .nth(1)
                    .and_then(|rest| rest.lines().next())
                    .and_then(|value| value.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if received.len() >= split + 4 + wanted {
                    break;
                }
            }
        }
        sink.lock().expect("captured").push(String::from_utf8_lossy(&received).into_owned());
        let _ = stream.write_all(&reply);
    });
    (format!("http://127.0.0.1:{port}"), captured, handle)
}

fn exchange_for(endpoint: &str) -> orion_auth::GrantExchange {
    let config = OAuthGrantConfig::new(
        "https://idp.example.test/authorize",
        endpoint,
        "client-id",
        "https://app.example.test/cb?slot=1",
    )
    .with_scopes(&["openid"]);
    let mut pending = PendingGrantStore::new(4);
    let mut entropy = CountingEntropy(0);
    let url = pending.begin(&config, &mut entropy, 0, 10_000).expect("begin");
    let state = url.split("state=").nth(1).and_then(|rest| rest.split('&').next()).expect("state").to_string();
    pending
        .complete_callback(&config, Some(&state), Some(&config.redirect_uri), Some("auth-code"), None, 10)
        .expect("callback")
}

#[test]
fn exchange_posts_form_and_parses_bounded_token_response() {
    let (base, captured, server) = serve_once(response(
        "200 OK",
        r#"{"access_token":"provider-access","token_type":"Bearer","refresh_token":"provider-refresh","expires_in":3600}"#,
        "",
    ));
    let endpoint = format!("{base}/token");
    let exchange = exchange_for(&endpoint);
    let result: GrantTokenSet = RemoteGrantExchanger::new(loopback_client())
        .with_authorization("Basic Y2xpZW50OnNlY3JldA==")
        .with_limits(8_192, 5_000)
        .exchange(&exchange)
        .expect("exchange succeeds");
    assert_eq!(result.access_token(), "provider-access");
    assert_eq!(result.refresh_token(), Some("provider-refresh"));
    assert_eq!(result.token_type(), "Bearer");
    let debug = format!("{:?}", RemoteGrantExchanger::new(loopback_client()));
    assert!(!debug.contains("Basic"), "authorization redacted from Debug: {debug}");
    let requests = captured.lock().expect("captured").clone();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with("POST /token"), "form POST used: {}", requests[0]);
    assert!(requests[0].to_lowercase().contains("content-type: application/x-www-form-urlencoded"));
    assert!(requests[0].to_lowercase().contains("authorization: basic "));
    assert!(requests[0].contains("grant_type=authorization_code"));
    assert!(requests[0].contains("code=auth-code"));
    assert!(requests[0].contains("redirect_uri=https%3A%2F%2Fapp.example.test%2Fcb%3Fslot%3D1"));
    assert!(requests[0].contains("client_id=client-id"));
    assert!(requests[0].contains(&format!("code_verifier={}", exchange.code_verifier())));
    server.join().expect("server");
}

#[test]
fn redirects_provider_errors_and_invalid_payloads_collapse_to_unauthorized() {
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (
            response("302 Found", "", "Location: http://127.0.0.1:1/steal\r\n"),
            "redirect response rejected",
        ),
        (
            response("401 Unauthorized", r#"{"error":"invalid_grant","error_description":"provider secret detail"}"#, ""),
            "provider error detail never leaks",
        ),
        (response("200 OK", r#"{"token_type":"Bearer"}"#, ""), "missing access token rejected"),
        (response("200 OK", "not-json", ""), "malformed body rejected"),
    ];
    for (reply, label) in cases {
        let (base, captured, server) = serve_once(reply);
        let endpoint = format!("{base}/token");
        let exchange = exchange_for(&endpoint);
        let error = RemoteGrantExchanger::new(loopback_client())
            .exchange(&exchange)
            .expect_err(label);
        assert_eq!(error, AccessFailure::Unauthorized, "{label}");
        let rendered = format!("{error:?}");
        assert!(!rendered.contains("provider secret detail"), "no body leak: {rendered}");
        assert_eq!(captured.lock().expect("captured").len(), 1, "{label}: single request, no redirect follow");
        server.join().expect("server");
    }

    let (base, _captured, server) = serve_once(response("200 OK", "{}", ""));
    let endpoint = format!("{base}/token");
    let exchange = exchange_for(&endpoint);
    let oversized = RemoteGrantExchanger::new(loopback_client())
        .with_limits(16, 5_000)
        .exchange(&exchange);
    assert_eq!(oversized, Err(AccessFailure::Unauthorized), "response byte cap enforced");
    server.join().expect("server");

    let exchange = exchange_for("http://127.0.0.1:1/token");
    assert_eq!(
        RemoteGrantExchanger::new(loopback_client()).exchange(&exchange),
        Err(AccessFailure::Unauthorized),
        "transport failure collapses to Unauthorized"
    );
}
