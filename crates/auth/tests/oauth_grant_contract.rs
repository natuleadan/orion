//! Sans-io OAuth authorization-code flow, state replay and token parser tests.

use orion_auth::{
    AccessFailure, GrantTokenSet, OAuthGrantConfig, PendingGrantStore,
};
use orion_contracts::EntropySource;

struct CounterEntropy(u8);

impl EntropySource for CounterEntropy {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for byte in dest {
            self.0 = self.0.wrapping_add(1);
            *byte = self.0;
        }
    }
}

fn config() -> OAuthGrantConfig {
    OAuthGrantConfig::new(
        "https://idp.example.test/authorize?prompt=consent",
        "https://idp.example.test/token",
        "client-id",
        "https://app.example.test/cb?slot=1",
    )
    .with_scopes(&["openid", "profile"])
}

#[test]
fn authorization_url_encodes_unreserved_once_and_preserves_query() {
    let mut store = PendingGrantStore::new(4);
    let mut entropy = CounterEntropy(0);
    let url = store.begin(&config(), &mut entropy, 1_000, 5_000).expect("begin");
    assert!(url.starts_with("https://idp.example.test/authorize?prompt=consent&response_type=code&"));
    assert!(url.contains("client_id=client-id"), "{url}");
    assert!(url.contains("redirect_uri=https%3A%2F%2Fapp.example.test%2Fcb%3Fslot%3D1"), "redirect percent-encoded once: {url}");
    assert!(!url.contains("%253A"), "no double encoding: {url}");
    assert!(url.contains("code_challenge_method=S256"), "{url}");
    assert!(url.contains("scope=openid%20profile"), "scope space encoded: {url}");
    assert_eq!(store.tracked(), 1);
    let state = url
        .split("state=")
        .nth(1)
        .and_then(|rest| rest.split('&').next())
        .expect("state present");
    assert_eq!(state.len(), 43, "32-byte base64url state without padding");
    assert!(!state.contains('=') && !state.contains('+') && !state.contains('/'));

    for bad in ["", "bad endpoint", "https://idp.example.test/\n"] {
        let mut invalid = config();
        invalid.authorization_endpoint = String::from(bad);
        assert_eq!(
            store.begin(&invalid, &mut CounterEntropy(0), 0, 1_000),
            Err(AccessFailure::InvalidInput),
            "control/invalid endpoint rejected: {bad:?}"
        );
    }
    let mut control_client = config();
    control_client.client_id = String::from("client\r\n");
    assert_eq!(store.begin(&control_client, &mut CounterEntropy(0), 0, 1_000), Err(AccessFailure::InvalidInput));
}

#[test]
fn callback_consumes_state_atomically_and_differentiates_errors() {
    let cfg = config();
    let mut store = PendingGrantStore::new(8);
    let url = store.begin(&cfg, &mut CounterEntropy(0), 1_000, 1_000).expect("begin");
    let state = url.split("state=").nth(1).and_then(|r| r.split('&').next()).expect("state").to_string();

    assert_eq!(
        store.complete_callback(&cfg, None, Some(&cfg.redirect_uri), Some("code"), None, 1_100).map(|_| ()),
        Err(AccessFailure::Unauthorized),
        "missing state rejected"
    );
    assert_eq!(
        store.complete_callback(&cfg, Some("unknown-state"), Some(&cfg.redirect_uri), Some("code"), None, 1_100).map(|_| ()),
        Err(AccessFailure::Unauthorized),
        "unknown state rejected"
    );
    assert_eq!(
        store.complete_callback(&cfg, Some(&state), Some(&cfg.redirect_uri), Some("code"), None, 2_000).map(|_| ()),
        Err(AccessFailure::TokenExpired),
        "expired grant reports expiry"
    );
    assert_eq!(
        store.complete_callback(&cfg, Some(&state), Some(&cfg.redirect_uri), Some("code"), None, 2_001).map(|_| ()),
        Err(AccessFailure::ReplayDetected),
        "state remains consumed after expiry error"
    );

    let url = store.begin(&cfg, &mut CounterEntropy(9), 3_000, 5_000).expect("second begin");
    let state2 = url.split("state=").nth(1).and_then(|r| r.split('&').next()).expect("state").to_string();
    assert_eq!(
        store.complete_callback(&cfg, Some(&state2), Some("https://evil.example.test/cb"), Some("code"), None, 3_100).map(|_| ()),
        Err(AccessFailure::InvalidInput),
        "redirect must match config exactly"
    );
    assert_eq!(
        store.complete_callback(&cfg, Some(&state2), Some(&cfg.redirect_uri), Some("code"), None, 3_101).map(|_| ()),
        Err(AccessFailure::ReplayDetected),
        "state consumed even when redirect mismatched"
    );

    let url = store.begin(&cfg, &mut CounterEntropy(20), 4_000, 5_000).expect("third begin");
    let state3 = url.split("state=").nth(1).and_then(|r| r.split('&').next()).expect("state").to_string();
    assert_eq!(
        store.complete_callback(&cfg, Some(&state3), Some(&cfg.redirect_uri), None, Some("access_denied"), 4_100).map(|_| ()),
        Err(AccessFailure::Unauthorized),
        "provider error consumes state without leaking details"
    );
    assert_eq!(
        store.complete_callback(&cfg, Some(&state3), Some(&cfg.redirect_uri), Some("code"), None, 4_101).map(|_| ()),
        Err(AccessFailure::ReplayDetected)
    );

    let url = store.begin(&cfg, &mut CounterEntropy(40), 5_000, 5_000).expect("fourth begin");
    let state4 = url.split("state=").nth(1).and_then(|r| r.split('&').next()).expect("state").to_string();
    let exchange = store
        .complete_callback(&cfg, Some(&state4), Some(&cfg.redirect_uri), Some("auth-code"), None, 5_100)
        .expect("valid callback");
    assert_eq!(exchange.code(), "auth-code");
    assert_eq!(exchange.redirect_uri(), cfg.redirect_uri);
    assert_eq!(exchange.client_id(), "client-id");
    assert_eq!(exchange.token_endpoint(), cfg.token_endpoint);
    assert_eq!(exchange.code_verifier().len(), 43);
    let debug = format!("{exchange:?}");
    assert!(!debug.contains("auth-code") && !debug.contains(exchange.code_verifier()), "secrets redacted: {debug}");
}

#[test]
fn pending_store_is_bounded_and_prunes_expired_entries() {
    let cfg = config();
    let mut store = PendingGrantStore::new(2);
    let mut entropy = CounterEntropy(1);
    assert!(store.begin(&cfg, &mut entropy, 0, 1_000).is_ok());
    assert!(store.begin(&cfg, &mut entropy, 0, 1_000).is_ok());
    assert!(store.begin(&cfg, &mut entropy, 0, 1_000).is_ok());
    assert!(store.tracked() <= 2, "pending store bounded at cap: {}", store.tracked());
    assert!(store.begin(&cfg, &mut entropy, 10_000, 1_000).is_ok());
    assert_eq!(store.tracked(), 1, "expired entries pruned before insert");
    let debug = format!("{store:?}");
    assert!(!debug.contains("state"), "store Debug shows counts only: {debug}");
}

#[test]
fn token_response_parser_enforces_limits_and_redacts_debug() {
    let set = GrantTokenSet::from_json(
        br#"{"access_token":"tok-1","token_type":"Bearer","refresh_token":"ref-1","expires_in":3600,"scope":"openid"}"#,
    )
    .expect("valid response");
    assert_eq!(set.access_token(), "tok-1");
    assert_eq!(set.refresh_token(), Some("ref-1"));
    assert_eq!(set.token_type(), "Bearer");
    assert_eq!(set.expires_in(), Some(3_600));
    assert_eq!(set.scope(), Some("openid"));
    let debug = format!("{set:?}");
    assert!(!debug.contains("tok-1") && !debug.contains("ref-1"), "tokens redacted: {debug}");

    for bad in [
        &b"{}"[..],
        br#"{"access_token":"","token_type":"Bearer"}"#,
        br#"{"access_token":"tok","token_type":""}"#,
        br#"{"access_token":"tok\r\n","token_type":"Bearer"}"#,
        br#"{"access_token":"tok","token_type":"Bearer","expires_in":-1}"#,
        br#"{"access_token":"tok","token_type":"Bearer","extra":{"a":[[[[[[[[[["x"]]]]]]]]]]}}"#,
        b"not-json",
    ] {
        assert_eq!(GrantTokenSet::from_json(bad), Err(AccessFailure::Unauthorized), "rejected {bad:?}");
    }
    let oversized = vec![b' '; 65_537];
    assert_eq!(GrantTokenSet::from_json(&oversized), Err(AccessFailure::Unauthorized));
    let long_field = format!("{{\"access_token\":\"{}\",\"token_type\":\"Bearer\"}}", "a".repeat(9_000));
    assert_eq!(GrantTokenSet::from_json(long_field.as_bytes()), Err(AccessFailure::Unauthorized));
}
