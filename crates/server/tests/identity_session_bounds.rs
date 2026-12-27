//! Identity service entropy injection, session caps and stale family pruning.

#![cfg(feature = "auth")]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use orion_auth::TokenIssuer;
use orion_codec::{JsonValue, parse_json};
use orion_contracts::EntropySource;
use orion_server::{IdentityConfig, IdentityService, InMemoryIdentityStore, KeyedPasswordHasher};

struct CountingEntropy(u8);

impl EntropySource for CountingEntropy {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0 = self.0.wrapping_add(1);
        dest.fill(self.0);
    }
}

fn service(config: IdentityConfig, entropy: Option<Box<dyn EntropySource + Send>>) -> IdentityService {
    let base = IdentityService::new(
        Arc::new(InMemoryIdentityStore::new()),
        Arc::new(KeyedPasswordHasher::new(b"identity-test-pepper-32-bytes!!")),
        TokenIssuer::new("id-k1", b"identity-hmac-signing-key-32byte!".to_vec()),
        config,
    );
    match entropy {
        Some(entropy) => base.with_entropy(entropy),
        None => base,
    }
}

fn post(service: &IdentityService, path: &str, body: &str, headers: &BTreeMap<String, String>) -> (u16, BTreeMap<String, JsonValue>) {
    let response = service
        .handle_http("POST", path, body.as_bytes(), headers)
        .unwrap_or_else(|| panic!("route {path} mounted"));
    let parsed = match parse_json(&String::from_utf8_lossy(&response.body)) {
        Ok(JsonValue::Object(map)) => map,
        _ => BTreeMap::new(),
    };
    (response.status, parsed)
}

fn field<'a>(map: &'a BTreeMap<String, JsonValue>, key: &str) -> &'a str {
    match map.get(key) {
        Some(JsonValue::String(value)) => value.as_str(),
        other => panic!("expected string {key}, got {other:?}"),
    }
}

#[test]
fn injected_entropy_drives_identity_identifiers() {
    let service = service(IdentityConfig::default(), Some(Box::new(CountingEntropy(0))));
    let empty = BTreeMap::new();
    let (status, _) = post(&service, "/auth/register", r#"{"username":"alice","password":"s3cr3t-password"}"#, &empty);
    assert_eq!(status, 201);
    let (status, login) = post(&service, "/auth/login", r#"{"username":"alice","password":"s3cr3t-password"}"#, &empty);
    assert_eq!(status, 200);
    let expected = "fam_AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMD.rt_BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
    assert_eq!(field(&login, "refresh_token"), expected, "identifiers derive from injected entropy only");
}

#[test]
fn session_caps_evict_and_prune_family_maps() {
    let service = service(IdentityConfig::default().with_session_caps(4, 1), None);
    let empty = BTreeMap::new();
    let (status, _) = post(&service, "/auth/register", r#"{"username":"alice","password":"s3cr3t-password"}"#, &empty);
    assert_eq!(status, 201);
    let (status, first) = post(&service, "/auth/login", r#"{"username":"alice","password":"s3cr3t-password"}"#, &empty);
    assert_eq!(status, 200);
    let first_refresh = String::from(field(&first, "refresh_token"));
    let (status, second) = post(&service, "/auth/login", r#"{"username":"alice","password":"s3cr3t-password"}"#, &empty);
    assert_eq!(status, 200);
    let second_refresh = String::from(field(&second, "refresh_token"));
    assert_ne!(first_refresh, second_refresh);

    let stale_body = format!(r#"{{"refresh_token":"{first_refresh}"}}"#);
    let (status, stale_response) = post(&service, "/auth/refresh", &stale_body, &empty);
    assert_eq!(status, 401, "evicted session family pruned and refresh rejected");
    assert_eq!(
        field(&stale_response, "code"),
        "IDENTITY_INVALID_REFRESH",
        "stale family mapping removed before refresh lookup"
    );

    let live_body = format!(r#"{{"refresh_token":"{second_refresh}"}}"#);
    let (status, rotated) = post(&service, "/auth/refresh", &live_body, &empty);
    assert_eq!(status, 200, "live family keeps rotating");
    assert_ne!(field(&rotated, "refresh_token"), second_refresh);
}

#[test]
fn concurrent_logins_serialize_distinct_families_through_injected_entropy() {
    let service = Arc::new(service(
        IdentityConfig::default(),
        Some(Box::new(CountingEntropy(0))),
    ));
    let empty = BTreeMap::new();
    let (status, _) = post(&service, "/auth/register", r#"{"username":"alice","password":"s3cr3t-password"}"#, &empty);
    assert_eq!(status, 201);
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let service = Arc::clone(&service);
            std::thread::spawn(move || {
                let empty = BTreeMap::new();
                let (status, body) = post(&service, "/auth/login", r#"{"username":"alice","password":"s3cr3t-password"}"#, &empty);
                assert_eq!(status, 200);
                String::from(field(&body, "refresh_token"))
            })
        })
        .collect();
    let tokens: BTreeSet<String> = handles.into_iter().map(|handle| handle.join().expect("thread")).collect();
    assert_eq!(tokens.len(), 8, "concurrent logins produce distinct families");
}
