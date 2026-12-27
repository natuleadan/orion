//! Outbound clients: trace propagation, certificate pinning, and datagram safety.

use std::collections::BTreeMap;
use orion_contracts::OperationCall;
use orion_client::{ClientTlsConfig, OutboundHttpClient, PinConfig}; use orion_mux::{ProtocolMux, DatagramProtocolAdapter, MatchPriority, UdpAntiAmplificationGuard};
use orion_security::SsrfPolicy;
use orion_client::client::OutboundBreakerState;

#[derive(Debug)] struct Dat;

impl DatagramProtocolAdapter for Dat {
 fn name(&self) -> &'static str { "dat" }
 fn max_datagram_size(&self) -> usize { 4 }
 fn matches_datagram(&self, p: &[u8]) -> MatchPriority { if p.starts_with(b"D") { MatchPriority::Dedicated } else { MatchPriority::NoMatch } }
}

#[test] fn child_traceparent_and_outbound_request_id_are_propagated() {
    let parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"; let child = OutboundHttpClient::child_traceparent(parent, "req-1").expect("valid child");
    assert!(child.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"), "trace id preserved"); assert_ne!(child, parent, "new span id generated");
    assert!(OutboundHttpClient::child_traceparent(parent, "bad\nheader").is_err(), "header injection rejected");
    let call = OperationCall { operation: String::from("https://example.com"), payload: Vec::new(), metadata: BTreeMap::from([(String::from("traceparent"), String::from(parent)), (String::from("x-request-id"), String::from("req-1"))]) };
    let client = OutboundHttpClient::new(SsrfPolicy::default(), ClientTlsConfig { client_cert_pem: None, client_key_pem: None, ca_pem: None, spki_pins: None }); let headers = client.outbound_headers(&call).expect("outbound headers");
    assert_eq!(headers.get("x-request-id").map(String::as_str), Some("req-1"), "request id forwarded"); assert_eq!(headers.get("traceparent").map(String::as_str), Some(child.as_str()), "child trace forwarded");
    client.open_breaker();
    assert_eq!(client.breaker_state(), OutboundBreakerState::Open, "breaker opens without transport"); }

#[test] fn pin_config_and_spki_verification() {
 let pin = PinConfig { allowed_pins: vec![String::from("sha256//pin")] }; assert_eq!(pin.allowed_pins.len(), 1, "pin configured");
 let digest = orion_crypto::spki_fingerprint(b"cert-der"); assert!(digest.starts_with("sha256/"), "spki digest canonical form");
 let client = orion_client::OutboundHttpClient::new(SsrfPolicy::default(), orion_client::ClientTlsConfig { client_cert_pem: None, client_key_pem: None, ca_pem: None, spki_pins: Some(PinConfig { allowed_pins: vec![String::from("sha256//pin")] }) });
 assert!(client.verify_spki("sha256//pin").is_ok(), "matching pin accepted"); assert!(client.verify_spki("sha256//other").is_err(), "foreign pin rejected");
}

#[test] fn datagram_adapter_and_anti_amplification() {
 let mut mux = ProtocolMux::new(); mux.register_datagram(Box::new(Dat)); assert_eq!(mux.route_datagram(b"D12"), Some("dat"), "datagram adapter routed");
 assert_eq!(mux.route_datagram(b"D12345"), None, "mtu ceiling enforced"); let mut guard = UdpAntiAmplificationGuard::new(2); guard.record_rx("1.2.3.4", 4); assert!(guard.try_tx("1.2.3.4", 8).is_ok(), "response within budget");
 assert_eq!(guard.try_tx("1.2.3.4", 1).expect_err("amplify").code(), "UDP_ANTI_AMPLIFICATION", "amplification refused");
}

#[test] fn configured_parent_traceparent_and_tracestate_are_forwarded() {
    let parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let client = OutboundHttpClient::new(SsrfPolicy::default(), ClientTlsConfig { client_cert_pem: None, client_key_pem: None, ca_pem: None, spki_pins: None })
        .with_parent_traceparent(Some(String::from(parent)), Some(String::from("vendor=v1")));
    let call = OperationCall { operation: String::from("https://example.com"), payload: Vec::new(), metadata: BTreeMap::from([(String::from("x-request-id"), String::from("req-9"))]) };
    let headers = client.outbound_headers(&call).expect("outbound headers");
    let forwarded = headers.get("traceparent").expect("child traceparent forwarded");
    assert!(forwarded.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"), "configured parent continues trace: {forwarded}");
    assert_ne!(forwarded, parent, "child span id differs from parent");
    assert_eq!(headers.get("tracestate").map(String::as_str), Some("vendor=v1"), "valid tracestate forwarded");

    let bare = OutboundHttpClient::new(SsrfPolicy::default(), ClientTlsConfig { client_cert_pem: None, client_key_pem: None, ca_pem: None, spki_pins: None });
    let bare_headers = bare.outbound_headers(&call).expect("bare outbound headers");
    assert!(!bare_headers.contains_key("traceparent"), "no configured parent, no traceparent header");
}

fn loopback_client() -> OutboundHttpClient {
    OutboundHttpClient::new(
        SsrfPolicy { allow_plain_http: true, allow_private_ips: true, allow_loopback: true },
        ClientTlsConfig::default(),
    )
}

fn spawn_canned_server(responses: Vec<&'static [u8]>) -> (std::net::SocketAddr, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_thread = std::sync::Arc::clone(&seen);
    std::thread::spawn(move || {
        for response in responses {
            let Ok((mut stream, _)) = listener.accept() else { break };
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = [0_u8; 4096];
            let mut got = Vec::new();
            loop {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(count) => {
                        got.extend_from_slice(&buf[..count]);
                        let text = String::from_utf8_lossy(&got);
                        if let Some(head_end) = text.find("\r\n\r\n") {
                            let declared = text[..head_end]
                                .lines()
                                .find_map(|line| {
                                    let (name, value) = line.split_once(':')?;
                                    name.trim().eq_ignore_ascii_case("content-length").then(|| value.trim().parse::<usize>().unwrap_or(0))
                                })
                                .unwrap_or(0);
                            if got.len() >= head_end + 4 + declared {
                                break;
                            }
                        }
                    }
                }
            }
            seen_thread.lock().expect("seen lock").push(String::from_utf8_lossy(&got).into_owned());
            let _ = stream.write_all(response);
        }
    });
    (addr, seen)
}

#[test]
fn fetch_response_retains_status_headers_and_body_on_404() {
    let (addr, _seen) = spawn_canned_server(vec![b"HTTP/1.1 404 Not Found\r\ncontent-type: text/plain\r\nx-one: 1\r\nset-cookie: a=1\r\nset-cookie: b=2\r\ncontent-length: 4\r\n\r\nnope"]);
    let client = loopback_client();
    let target = orion_client::ClientTarget::Url(format!("http://{addr}/missing"));
    let response = client.fetch_response(&target, 4096, 2_000).expect("response object");
    assert_eq!(response.status, 404);
    assert_eq!(response.header("x-one"), Some("1"));
    assert_eq!(response.header_values("set-cookie"), vec!["a=1", "b=2"]);
    assert_eq!(response.body, b"nope");
    assert!(!response.is_success());
}

#[test]
fn head_exchange_tolerates_declared_length_without_body() {
    let (addr, _seen) = spawn_canned_server(vec![b"HTTP/1.1 200 OK\r\ncontent-length: 99\r\n\r\n"]);
    let client = loopback_client();
    let target = orion_client::ClientTarget::Url(format!("http://{addr}/thing"));
    let response = client.fetch_response_method(&target, "HEAD", &[], &[], 4096, 2_000).expect("head ok");
    assert_eq!(response.status, 200);
    assert!(response.body.is_empty(), "HEAD carries no body bytes");
}

#[test]
fn bounded_redirect_follow_converts_post_to_get_and_stores_cookie() {
    let (addr, seen) = spawn_canned_server(vec![
        b"HTTP/1.1 302 Found\r\nlocation: /final\r\nset-cookie: sid=abc; Path=/\r\ncontent-length: 0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 6\r\n\r\nlanded",
    ]);
    let store = std::sync::Arc::new(orion_client::OutboundCookieStore::new());
    let client = loopback_client()
        .with_cookie_store(std::sync::Arc::clone(&store))
        .with_redirect_policy(orion_client::RedirectPolicy::BoundedFollow { max_hops: 2 });
    let target = orion_client::ClientTarget::Url(format!("http://{addr}/start"));
    let response = client
        .fetch_response_method(&target, "POST", b"payload", &[], 4096, 2_000)
        .expect("followed response");
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"landed");
    let requests = seen.lock().expect("seen").clone();
    assert_eq!(requests.len(), 2, "one redirect hop followed: {requests:?}");
    assert!(requests[1].starts_with("GET /final"), "302 converts POST to GET: {}", requests[1]);
    assert_eq!(store.len(), 1, "hop response cookie stored");
}

#[test]
fn no_follow_policy_returns_redirect_response_unchanged() {
    let (addr, _seen) = spawn_canned_server(vec![b"HTTP/1.1 302 Found\r\nlocation: /elsewhere\r\ncontent-length: 0\r\n\r\n"]);
    let client = loopback_client();
    let target = orion_client::ClientTarget::Url(format!("http://{addr}/start"));
    let response = client.fetch_response(&target, 4096, 2_000).expect("3xx returned as-is");
    assert_eq!(response.status, 302);
}
