//! Session identifier privacy, entropy derivation, bounded store pruning and cookie composition.

use orion_auth::{
    AccessFailure, RefreshFamilyStore, SameSitePolicy, SessionCookieBuilder, SessionId,
    SessionVaultPort, VolatileSessionStore,
};
use orion_contracts::EntropySource;

struct PatternEntropy(u8);

impl EntropySource for PatternEntropy {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for byte in dest {
            *byte = self.0;
            self.0 = self.0.wrapping_add(1);
        }
    }
}

#[test]
fn session_id_debug_is_redacted_and_entropy_ids_are_validated() {
    let id = SessionId::new("ses_secret_value_123").expect("valid id");
    let rendered = format!("{id:?}");
    assert_eq!(rendered, "SessionId(<redacted>)");
    assert!(!rendered.contains("ses_secret_value_123"));

    let mut entropy = PatternEntropy(0);
    let first = SessionId::from_entropy(&mut entropy).expect("entropy id");
    let second = SessionId::from_entropy(&mut entropy).expect("entropy id");
    assert_ne!(first, second, "entropy source advances each call");
    for candidate in [&first, &second] {
        assert_eq!(candidate.as_str().len(), 32, "24 bytes base64url");
        assert!(candidate.as_str().bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    }
    assert!(SessionId::new("bad id").is_err());
    assert!(SessionId::new("bad/id").is_err());
}

#[test]
fn volatile_store_prunes_expired_sessions_and_keeps_bounded_maps() {
    let mut store = VolatileSessionStore::new(10, 100);
    store.create("s1", "alice", 0).expect("create");
    store.create("s2", "bob", 5).expect("create");
    assert_eq!(store.prune_expired(10), vec![String::from("s1")], "only expired id returned");
    let clock = orion_contracts::test_util::SyntheticClock::new(10_000);
    assert_eq!(
        store.serialized_session("s1", &clock),
        Err(orion_auth::session_store::SerializedSessionError::UnknownSession),
        "prune removed expired session from the store map"
    );
    assert_eq!(SessionVaultPort::get(&mut store, "s1", 10), None);
    assert!(SessionVaultPort::get(&mut store, "s2", 10).is_some());
    assert_eq!(store.prune_expired(9), Vec::<String>::new());

    let mut bounded = VolatileSessionStore::new(100, 1_000)
        .with_max_entries(2)
        .with_max_sessions_per_subject(1);
    bounded.create("a1", "alice", 0).expect("create");
    bounded.create("a2", "alice", 0).expect("create");
    assert_eq!(bounded.prune_expired(0), Vec::<String>::new());
    assert!(SessionVaultPort::get(&mut bounded, "a1", 0).is_none(), "per-subject cap evicts oldest");
    assert!(SessionVaultPort::get(&mut bounded, "a2", 0).is_some());
    bounded.create("b1", "bob", 0).expect("create");
    assert!(SessionVaultPort::get(&mut bounded, "a2", 0).is_some());
    assert!(SessionVaultPort::get(&mut bounded, "b1", 0).is_some());
}

#[test]
fn refresh_family_store_prunes_revoked_families() {
    let mut families = RefreshFamilyStore::default();
    families.create_family("fam-live", "alice", "j1");
    families.create_family("fam-reused", "bob", "j2");
    assert!(families.contains_family("fam-live"));
    assert_eq!(families.tracked(), 2);
    assert_eq!(families.rotate("fam-reused", "j2", "j3").expect("rotate"), "bob");
    assert_eq!(
        families.rotate("fam-reused", "j2", "j4"),
        Err(AccessFailure::ReplayDetected),
        "reuse detects and revokes family"
    );
    assert_eq!(families.prune_revoked(), 1);
    assert!(families.contains_family("fam-live"));
    assert!(!families.contains_family("fam-reused"));
    assert_eq!(families.tracked(), 1);
}

#[test]
fn session_cookie_composition_caps_max_age_and_rotates_login_id() {
    let mut store = VolatileSessionStore::new(60, 300);
    let first_id = SessionId::from_entropy(&mut PatternEntropy(1)).expect("id");
    store.create(first_id.as_str(), "alice", 0).expect("create");
    let record = store.touch(first_id.as_str(), 10).expect("touch");
    let builder = SessionCookieBuilder::new("__Host-session")
        .with_same_site(SameSitePolicy::Lax);
    let header = builder.build_with_record(&first_id, &record, 10).expect("header");
    assert!(header.contains("Max-Age=60"), "earlier deadline governs max-age: {header}");
    assert!(header.contains("; Secure") && header.contains("; HttpOnly") && header.contains("SameSite=Lax"));

    let next_id = SessionId::from_entropy(&mut PatternEntropy(50)).expect("id");
    store.rotate(first_id.as_str(), next_id.as_str(), 20).expect("rotate");
    let rotated_record = store.touch(next_id.as_str(), 20).expect("touch");
    let rotated = builder.build_with_record(&next_id, &rotated_record, 20).expect("rotated header");
    assert!(rotated.contains(&format!("__Host-session={}", next_id.as_str())));
    assert!(!rotated.contains(first_id.as_str()), "rotated cookie never emits retired id");
    assert!(SessionVaultPort::get(&mut store, first_id.as_str(), 20).is_none());
}

#[test]
fn session_record_kv_recipe_with_fake_kv_treats_expired_or_corrupt_as_miss() {
    use orion_auth::SessionRecord;
    use std::collections::BTreeMap;

    struct FakeKv(BTreeMap<String, (Vec<u8>, u64)>);
    impl FakeKv {
        fn save(&mut self, session_id: &str, record: &SessionRecord, now_secs: u64) {
            let ttl_secs = record.abs_expires_at.min(record.idle_expires_at).saturating_sub(now_secs);
            self.0.insert(String::from(session_id), (record.encode_kv().expect("encodes"), now_secs + ttl_secs));
        }
        fn get(&self, session_id: &str, now_secs: u64) -> Option<SessionRecord> {
            let (bytes, expires) = self.0.get(session_id)?;
            if now_secs >= *expires {
                return None;
            }
            SessionRecord::decode_kv(bytes).ok()
        }
        fn remove(&mut self, session_id: &str) -> bool {
            self.0.remove(session_id).is_some()
        }
    }

    let record = SessionRecord {
        subject: String::from("alice"),
        abs_expires_at: 100,
        idle_expires_at: 50,
    };
    let mut kv = FakeKv(BTreeMap::new());
    kv.save("s1", &record, 10);
    assert_eq!(kv.get("s1", 10).as_ref().map(|r| r.subject.as_str()), Some("alice"));
    assert_eq!(kv.get("s1", 50), None, "store TTL derived from earlier deadline");
    assert!(kv.remove("s1") && !kv.remove("s1"));
    kv.0.insert(String::from("corrupt"), (vec![0xff, 0x01], 100));
    assert_eq!(kv.get("corrupt", 10), None, "corrupt record treated as miss/revoked");
}
