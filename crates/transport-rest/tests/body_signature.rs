//! Body signature middleware: canonical chain, freshness, key pinning.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use orion_contracts::Timestamp;
use orion_transport_rest::{
    BodySignatureVerifier, BodySigner, HmacBodySigner, HttpMethod, HttpRequest, RestError,
};


struct StubEpochClock(u64);

impl orion_contracts::Clock for StubEpochClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_millis(i64::try_from(self.0).unwrap_or(i64::MAX))
    }
}

fn middleware() -> BodySignatureVerifier {
    let signer: Arc<dyn BodySigner> =
        Arc::new(HmacBodySigner::try_new("key-1", b"shared-secret".to_vec()).expect("valid signer"));
    BodySignatureVerifier::try_new(signer, "key-1", 300).expect("valid middleware")
        .with_clock(Arc::new(StubEpochClock(1_700_000_000_000)))
}

fn signed_request(middleware: &BodySignatureVerifier, body: &[u8]) -> HttpRequest {
    let signed = middleware
        .sign_response(HttpMethod::Post, "/orders", "page=1", body, 1_700_000_000)
        .expect("signs");
    let mut headers = signed.to_headers();
    headers.push((String::from("host"), String::from("api.test")));
    HttpRequest::new(HttpMethod::Post, "/orders", "page=1", &headers, body, 0)
}

#[test]
fn valid_signature_passes_and_tamper_fails() {
    let middleware = middleware();
    let request = signed_request(&middleware, br#"{"item":1}"#);
    middleware.verify_request(&request).expect("valid signature verifies");

    let tampered = HttpRequest::new(
        HttpMethod::Post,
        "/orders",
        "page=1",
        request.headers(),
        br#"{"item":2}"#,
        0,
    );
    assert_eq!(
        middleware.verify_request(&tampered),
        Err(RestError::BadRequest("body signature mismatch"))
    );
}

#[test]
fn freshness_is_checked_before_signature() {
    let middleware = middleware();
    // Stale timestamp AND garbage signature: freshness wins.
    let headers = vec![
        (String::from("x-signature-key-id"), String::from("key-1")),
        (String::from("x-signature-timestamp"), String::from("1000")),
        (String::from("x-signature"), String::from("00")),
    ];
    let request = HttpRequest::new(HttpMethod::Post, "/orders", "", &headers, b"{}", 0);
    assert_eq!(
        middleware.verify_request(&request),
        Err(RestError::BadRequest("stale body signature")),
        "stale captures reject before signature verification"
    );
}

#[test]
fn missing_wrong_key_and_oversized_reject() {
    let middleware = middleware();
    let unsigned = HttpRequest::new(HttpMethod::Post, "/orders", "", &[], b"{}", 0);
    assert_eq!(
        middleware.verify_request(&unsigned),
        Err(RestError::BadRequest("missing body signature"))
    );

    let wrong_key = middleware.sign_response(HttpMethod::Post, "/orders", "", b"{}", 1_700_000_000);
    assert!(wrong_key.is_ok(), "middleware signs with its configured key");

    let wrong_signer: Arc<dyn BodySigner> =
        Arc::new(HmacBodySigner::try_new("other", b"shared-secret".to_vec()).expect("valid signer"));
    let other = BodySignatureVerifier::try_new(wrong_signer, "key-1", 300).expect("valid middleware")
        .with_clock(Arc::new(StubEpochClock(1_700_000_000_000)));
    let signed = signed_request(&middleware, b"{}");
    assert_eq!(
        other.verify_request(&signed),
        Err(RestError::BadRequest("body signature mismatch")),
        "unknown key id collapses to mismatch"
    );

    let small_signer: Arc<dyn BodySigner> =
        Arc::new(HmacBodySigner::try_new("key-1", b"shared-secret".to_vec()).expect("valid signer"));
    let small = BodySignatureVerifier::try_new(small_signer, "key-1", 300)
        .expect("valid middleware")
    .with_max_body_bytes(4)
    .with_clock(Arc::new(StubEpochClock(1_700_000_000_000)));
    let big = signed_request(&middleware, b"12345");
    assert_eq!(small.verify_request(&big), Err(RestError::PayloadLimitExceeded));
}


// Known-answer vector computed independently of this crate
// (Python hashlib/hmac over the literal canonical string), so a
// canonical-format drift cannot hide behind a self-consistent
// round-trip through `canonical()` itself.
#[test]
fn canonical_known_answer_pins_the_wire_format() {
    let middleware = middleware();
    let canonical = middleware.canonical(
        HttpMethod::Post,
        "/orders",
        "page=1",
        br#"{"item":1}"#,
        1_700_000_000,
    );
    assert_eq!(
        canonical.as_slice(),
        b"1700000000\nPOST\n/orders\npage=1\n8a90f2b609081eaf2e6fd34f85016f6a865cb41be9c56e2883c3c3e70385cebd",
        "canonical bytes are a frozen wire format"
    );
    let signed = middleware
        .sign_response(HttpMethod::Post, "/orders", "page=1", br#"{"item":1}"#, 1_700_000_000)
        .expect("signs");
    assert_eq!(
        signed.signature_hex, "47eb675bceff3588acd2c94f020ba1d0fe4170eba5e9263ef4f2c91caaae9ffd",
        "HMAC-SHA256 known answer over the canonical bytes"
    );
    assert_eq!(
        signed.to_headers(),
        vec![
            (String::from("x-signature-key-id"), String::from("key-1")),
            (String::from("x-signature-timestamp"), String::from("1700000000")),
            (
                String::from("x-signature"),
                String::from("47eb675bceff3588acd2c94f020ba1d0fe4170eba5e9263ef4f2c91caaae9ffd")
            ),
        ]
    );
}

#[test]
fn invalid_timestamps_collapse_and_future_within_window_passes() {
    let middleware = middleware();
    for raw in ["-1", "abc", "99999999999999999999999", ""] {
        let headers = vec![
            (String::from("x-signature-key-id"), String::from("key-1")),
            (String::from("x-signature-timestamp"), String::from(raw)),
            (String::from("x-signature"), String::from("00")),
        ];
        let request = HttpRequest::new(HttpMethod::Post, "/orders", "", &headers, b"{}", 0);
        assert_eq!(
            middleware.verify_request(&request),
            Err(RestError::BadRequest("invalid body signature timestamp")),
            "timestamp {raw:?}"
        );
    }
    // Future inside the window: accepted (signature-bound, documented residual).
    let signed = middleware
        .sign_response(HttpMethod::Post, "/orders", "", b"{}", 1_700_000_120)
        .expect("signs");
    let request = HttpRequest::new(
        HttpMethod::Post,
        "/orders",
        "",
        &signed.to_headers(),
        b"{}",
        0,
    );
    middleware.verify_request(&request).expect("future within window verifies");
}

#[test]
fn key_pin_and_control_separators_reject() {
    let middleware = middleware();
    let signed = signed_request(&middleware, b"{}");
    let headers: Vec<(String, String)> = signed
        .headers()
        .iter()
        .map(|(name, value)| {
            if name.eq_ignore_ascii_case("x-signature-key-id") {
                (name.clone(), String::from("key-2"))
            } else {
                (name.clone(), value.clone())
            }
        })
        .collect();
    let wrong_key = HttpRequest::new(HttpMethod::Post, "/orders", "page=1", &headers, b"{}", 0);
    assert_eq!(
        middleware.verify_request(&wrong_key),
        Err(RestError::BadRequest("body signature mismatch")),
        "presented key id is pinned to the middleware key"
    );

    // Control separator in path: even a signature computed over
    // the ambiguous canonical form must not verify.
    let canonical = middleware.canonical(HttpMethod::Post, "/a\nb", "", b"{}", 1_700_000_000);
    let raw_signer =
        HmacBodySigner::try_new("key-1", b"shared-secret".to_vec()).expect("valid signer");
    let signature = raw_signer.sign("key-1", &canonical).expect("signs");
    let hex_sig = signature.iter().fold(String::new(), |mut acc, b| {
        use std::fmt::Write as _;
        let _ = write!(acc, "{b:02x}");
        acc
    });
    let headers = vec![
        (String::from("x-signature-key-id"), String::from("key-1")),
        (String::from("x-signature-timestamp"), String::from("1700000000")),
        (String::from("x-signature"), hex_sig),
    ];
    let request = HttpRequest::new(HttpMethod::Post, "/a\nb", "", &headers, b"{}", 0);
    assert_eq!(
        middleware.verify_request(&request),
        Err(RestError::BadRequest("body signature mismatch"))
    );
    assert!(
        middleware
            .sign_response(HttpMethod::Post, "/a\nb", "", b"{}", 1_700_000_000)
            .is_err(),
        "signing refuses control-bearing paths"
    );
}

#[test]
fn sign_response_respects_the_body_cap() {
    let signer: Arc<dyn BodySigner> =
        Arc::new(HmacBodySigner::try_new("key-1", b"shared-secret".to_vec()).expect("valid signer"));
    let middleware = BodySignatureVerifier::try_new(signer, "key-1", 300)
        .expect("valid middleware")
        .with_max_body_bytes(4)
        .with_clock(Arc::new(StubEpochClock(1_700_000_000_000)));
    assert_eq!(
        middleware.sign_response(HttpMethod::Post, "/orders", "", b"12345", 1_700_000_000),
        Err(RestError::PayloadLimitExceeded)
    );
    assert!(middleware
        .sign_response(HttpMethod::Post, "/orders", "", b"1234", 1_700_000_000)
        .is_ok());
}

#[test]
fn constructors_reject_empty_secrets_and_bad_key_ids() {
    assert!(HmacBodySigner::try_new("key-1", Vec::new()).is_err(), "empty secret");
    assert!(HmacBodySigner::try_new("", b"s".to_vec()).is_err(), "empty key id");
    assert!(HmacBodySigner::try_new("bad key", b"s".to_vec()).is_err(), "space in key id");
    assert!(HmacBodySigner::try_new("bad\rkey", b"s".to_vec()).is_err(), "CR in key id");
    let signer: Arc<dyn BodySigner> =
        Arc::new(HmacBodySigner::try_new("key-1", b"s".to_vec()).expect("valid signer"));
    assert!(BodySignatureVerifier::try_new(Arc::clone(&signer), "", 300).is_err());
    assert!(BodySignatureVerifier::try_new(signer, "key-1", 300).is_ok());
}

#[test]
fn middleware_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<BodySignatureVerifier>();
}

#[test]
fn signer_debug_redacts_the_secret() {
    let signer = HmacBodySigner::try_new("key-1", b"super-secret-value".to_vec()).expect("valid signer");
    let rendered = format!("{signer:?}");
    assert!(rendered.contains("[REDACTED]"), "secret redacted: {rendered}");
    assert!(!rendered.contains("super-secret"), "secret never printed: {rendered}");
}

fn guarded_middleware(capacity: usize) -> BodySignatureVerifier {
    middleware().with_replay_guard(capacity)
}

fn guarded_request(middleware: &BodySignatureVerifier, nonce: &str, body: &[u8]) -> HttpRequest {
    let signed = middleware
        .sign_with_nonce(HttpMethod::Post, "/orders", "page=1", body, 1_700_000_000, nonce)
        .expect("guarded sign");
    HttpRequest::new(HttpMethod::Post, "/orders", "page=1", &signed.to_headers(), body, 0)
}

#[test]
fn guarded_signature_verifies_once_then_replay_rejects() {
    let middleware = guarded_middleware(4);
    let body = br#"{"item":1}"#;
    let request = guarded_request(&middleware, "nonce-1", body);
    middleware.verify_request(&request).expect("first guarded verification");
    assert_eq!(
        middleware.verify_request(&request),
        Err(RestError::BadRequest("body signature mismatch")),
        "verbatim replay rejected"
    );
    let fresh = guarded_request(&middleware, "nonce-2", body);
    middleware.verify_request(&fresh).expect("fresh nonce verifies");
}

#[test]
fn guarded_missing_or_invalid_nonce_rejects() {
    let middleware = guarded_middleware(4);
    let body = b"{}";
    let request = guarded_request(&middleware, "nonce-1", body);
    let without_nonce: Vec<_> = request
        .headers()
        .iter()
        .filter(|(name, _value)| name != "x-signature-nonce")
        .cloned()
        .collect();
    let missing = HttpRequest::new(HttpMethod::Post, "/orders", "page=1", &without_nonce, body, 0);
    assert_eq!(
        middleware.verify_request(&missing),
        Err(RestError::BadRequest("body signature mismatch")),
        "guarded route without nonce rejects"
    );
    let mut bad_headers = request.headers().to_vec();
    for (name, value) in &mut bad_headers {
        if name == "x-signature-nonce" {
            *value = String::from("bad nonce");
        }
    }
    let invalid = HttpRequest::new(HttpMethod::Post, "/orders", "page=1", &bad_headers, body, 0);
    assert_eq!(
        middleware.verify_request(&invalid),
        Err(RestError::BadRequest("body signature mismatch")),
        "guarded route with invalid nonce rejects"
    );
}

#[test]
fn guarded_capacity_full_rejects_without_eviction() {
    let middleware = guarded_middleware(1);
    let body = b"{}";
    let first = guarded_request(&middleware, "nonce-1", body);
    middleware.verify_request(&first).expect("first nonce fills the guard");
    let second = guarded_request(&middleware, "nonce-2", body);
    assert_eq!(
        middleware.verify_request(&second),
        Err(RestError::BadRequest("body signature mismatch")),
        "full guard fails closed"
    );
    assert_eq!(
        middleware.verify_request(&first),
        Err(RestError::BadRequest("body signature mismatch")),
        "live nonce not evicted by overflow attempt"
    );
}

struct AdvanceableClock(AtomicU64);

impl orion_contracts::Clock for AdvanceableClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_millis(i64::try_from(self.0.load(Ordering::SeqCst)).unwrap_or(i64::MAX))
    }
}

#[test]
fn guarded_nonce_replay_rejected_at_final_valid_second_then_reusable_after_expiry() {
    let clock = Arc::new(AdvanceableClock(AtomicU64::new(1_700_000_000_000)));
    let hmac_signer: Arc<dyn BodySigner> =
        Arc::new(HmacBodySigner::try_new("key-1", b"shared-secret".to_vec()).expect("valid signer"));
    let middleware = BodySignatureVerifier::try_new(hmac_signer, "key-1", 300)
        .expect("valid middleware")
        .with_clock(Arc::<AdvanceableClock>::clone(&clock))
        .with_replay_guard(4);
    let body = b"{}";
    let signed = middleware
        .sign_with_nonce(HttpMethod::Post, "/orders", "page=1", body, 1_700_000_000, "nonce-1")
        .expect("guarded sign");
    let request = HttpRequest::new(HttpMethod::Post, "/orders", "page=1", &signed.to_headers(), body, 0);
    middleware.verify_request(&request).expect("first verification");
    clock.0.store(1_700_000_300_000, Ordering::SeqCst);
    assert_eq!(
        middleware.verify_request(&request),
        Err(RestError::BadRequest("body signature mismatch")),
        "replay rejected in the final valid second"
    );
    clock.0.store(1_700_000_301_000, Ordering::SeqCst);
    let signed_fresh = middleware
        .sign_with_nonce(HttpMethod::Post, "/orders", "page=1", body, 1_700_000_301, "nonce-1")
        .expect("fresh guarded sign");
    let fresh = HttpRequest::new(HttpMethod::Post, "/orders", "page=1", &signed_fresh.to_headers(), body, 0);
    middleware.verify_request(&fresh).expect("same nonce reusable after expiry with fresh timestamp");
}

#[test]
fn guarded_canonical_known_answer_pins_wire_format() {
    let middleware = guarded_middleware(4);
    let canonical = middleware.canonical_with_nonce(
        HttpMethod::Post,
        "/orders",
        "page=1",
        br#"{"item":1}"#,
        1_700_000_000,
        "nonce-1",
    );
    assert_eq!(
        canonical.as_slice(),
        b"1700000000\nPOST\n/orders\npage=1\n8a90f2b609081eaf2e6fd34f85016f6a865cb41be9c56e2883c3c3e70385cebd\nnonce-1",
        "guarded canonical bytes are a frozen wire format"
    );
}

#[test]
fn guarded_concurrent_replay_exactly_one_wins() {
    let middleware = Arc::new(guarded_middleware(16));
    let request = guarded_request(&middleware, "nonce-race", b"{}");
    let headers_template = request.headers().to_vec();
    let wins = Arc::new(AtomicU64::new(0));
    std::thread::scope(|scope| {
        for _ in 0..8 {
            let shared = Arc::clone(&middleware);
            let headers = headers_template.clone();
            let wins = Arc::clone(&wins);
            scope.spawn(move || {
                let concurrent = HttpRequest::new(HttpMethod::Post, "/orders", "page=1", &headers, b"{}", 0);
                if shared.verify_request(&concurrent).is_ok() {
                    wins.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });
    assert_eq!(wins.load(Ordering::SeqCst), 1, "exactly one concurrent verification wins");
}

#[test]
fn guarded_nonce_header_name_case_and_newline_nonce() {
    let middleware = guarded_middleware(4);
    assert!(
        middleware
            .sign_with_nonce(HttpMethod::Post, "/orders", "", b"{}", 1_700_000_000, "bad\nnonce")
            .is_err(),
        "newline nonce rejected at sign time"
    );
    let signed = middleware
        .sign_with_nonce(HttpMethod::Post, "/orders", "page=1", b"{}", 1_700_000_000, "nonce-case")
        .expect("guarded sign");
    let mut headers = signed.to_headers();
    for (name, _value) in &mut headers {
        if name == "x-signature-nonce" {
            *name = String::from("X-SIGNATURE-NONCE");
        }
    }
    let request = HttpRequest::new(HttpMethod::Post, "/orders", "page=1", &headers, b"{}", 0);
    middleware.verify_request(&request).expect("mixed-case nonce header name verifies");
}
