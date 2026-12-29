//! Structural check pairing data access helpers with their behavioral gates.

const ACCESS: &str = include_str!("../../data/src/access.rs");
const UOW: &str = include_str!("../../data/src/uow.rs");
const QUERY: &str = include_str!("../../data/src/query.rs");
const LIB: &str = include_str!("../../data/src/lib.rs");
const LOCK: &str = include_str!("../../data/src/lock.rs");
const MANIFEST: &str = include_str!("../../data/Cargo.toml");

#[test]
fn cursor_page_and_crud_helpers_are_gated_by_crypto_feature() {
    assert!(ACCESS.contains("verify_cursor(key, token)?"));
    assert!(ACCESS.contains("as_slice()") && ACCESS.contains("try_into()"));
    assert!(ACCESS.contains("policy.ensure_allowed(operation)?"));
    assert!(ACCESS.contains("pub fn purge_by_id"));
    assert!(LIB.contains("feature = \"crypto\""));
    assert!(LIB.contains("feature = \"alloc\""));
    assert!(LIB.contains("target_has_atomic"));
    assert!(QUERY.contains("pub fn ensure_allowed"));
}

#[test]
fn drop_and_error_paths_keep_behavioral_evidence() {
    assert!(UOW.contains("Drop for GenericInMemoryUnitOfWork"));
    assert!(UOW.contains("pub fn to_problem_json"));
    assert!(UOW.contains("fn translate_code"));
    assert!(ACCESS.contains("gated_access_helpers_are_observable") || ACCESS.contains("page_resolves_a_signed_offset"));
}

/// The lock is a consumer-provided port: no lock crate may appear in the
/// production `[dependencies]` (only `[dev-dependencies]` for our own tests).
#[test]
fn lock_primitive_is_a_consumer_provided_port() {
    assert!(LOCK.contains("pub trait LockFactory"));
    assert!(LOCK.contains("pub trait Lock"));
    assert!(LOCK.contains("pub struct PoisonError"));
    assert!(LOCK.contains("pub struct StdFactory"));
    assert!(!LOCK.contains("spin_impl"), "vendored wrapper must stay deleted");
    let (prod_deps, _) = MANIFEST
        .split_once("[dev-dependencies]")
        .expect("data manifest keeps a dev-dependencies section");
    assert!(
        !prod_deps.contains("spin"),
        "spin must not be a production dependency of orion-data"
    );
    assert!(
        MANIFEST.contains("spin = { version = \"=0.12.3\""),
        "test-only spin stays exactly pinned"
    );
}

#[test]
fn data_manifest_uses_weak_crypto_features_and_forbids_concrete_db_drivers() {
    assert!(
        MANIFEST.contains("natuleadan-orion-crypto?/alloc"),
        "alloc feature must propagate crypto weakly via ?"
    );
    assert!(
        MANIFEST.contains("natuleadan-orion-crypto?/std"),
        "std feature must propagate crypto weakly via ?"
    );
    for forbidden in ["sqlx", "diesel", "tokio-postgres", "redis", "rusqlite", "redb", "rocksdb"] {
        assert!(
            !MANIFEST.contains(forbidden),
            "orion-data must remain engine-agnostic (found {forbidden})"
        );
    }
}
