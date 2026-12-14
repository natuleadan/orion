#![cfg(feature = "auth")]
#![allow(missing_docs, reason = "integration test")]

use orion_auth::{
    AccessFailure, VolatileSessionStore, RoleHierarchy, SessionCookieBuilder, SessionId,
};

#[test]
fn grants_and_roles_hierarchy_enforces_pending_expiry_wildcards_and_cycles() {
    let mut roles = RoleHierarchy::new();
    roles.add_inheritance("admin", "editor").expect("admin->editor");
    roles.add_inheritance("editor", "viewer").expect("editor->viewer");
    assert_eq!(
        roles.add_inheritance("viewer", "admin"),
        Err(AccessFailure::RoleCycleDetected)
    );
    roles.grant("viewer", "orders:*");
    assert!(roles.is_allowed("admin", "orders:read", 100));
    assert!(
        !roles.is_allowed("admin", "orders_admin:write", 100),
        "wildcard prefix must not cross resource boundary"
    );

    roles.set_pending_until("temp_ops", 200);
    roles.grant("temp_ops", "ops:restart");
    assert!(!roles.is_allowed("temp_ops", "ops:restart", 199));
    assert!(roles.is_allowed("temp_ops", "ops:restart", 200));

    roles.set_expires_at("temp_ops", 500);
    assert!(roles.is_allowed("temp_ops", "ops:restart", 499));
    assert!(!roles.is_allowed("temp_ops", "ops:restart", 500));
}

#[test]
fn session_cookie_prefixes_and_store_rotation_reject_injection() {
    assert!(SessionId::new("sess-valid_123").is_ok());
    assert!(SessionId::new("bad\r\nset-cookie: x=1").is_err());
    assert!(SessionId::new("bad;path=/").is_err());

    let sid = SessionId::new("tok-1").expect("id");
    let cookie = SessionCookieBuilder::new("__Host-sid")
        .with_max_age_secs(3600)
        .build(&sid)
        .expect("host cookie");
    assert!(cookie.contains("__Host-sid=tok-1"));
    assert!(cookie.contains("Path=/"));
    assert!(cookie.contains("Secure"));
    assert!(cookie.contains("HttpOnly"));

    let mut store = VolatileSessionStore::new(60, 3600).with_max_sessions_per_subject(2);
    for idx in 1..=3 {
        store
            .create(format!("sid-{idx}"), "user-1", 100 + idx)
            .expect("create");
    }
    assert!(store.touch("sid-1", 105).is_err(), "LRU evicts oldest per-subject");
    assert!(store.touch("sid-2", 105).is_ok());
    assert!(store.touch("sid-3", 105).is_ok());

    store.rotate("sid-2", "sid-2-new", 106).expect("rotate");
    assert!(store.touch("sid-2", 106).is_err());
    assert!(store.touch("sid-2-new", 106).is_ok());
}
