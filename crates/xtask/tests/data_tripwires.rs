//! Structural tripwire pairing data access helpers with their behavioral gates.

const ACCESS: &str = include_str!("../../data/src/access.rs");
const UOW: &str = include_str!("../../data/src/uow.rs");
const QUERY: &str = include_str!("../../data/src/query.rs");
const LIB: &str = include_str!("../../data/src/lib.rs");

#[test]
fn cursor_page_and_crud_helpers_are_gated_by_crypto_feature() {
    assert!(ACCESS.contains("verify_cursor(key, token)?"));
    assert!(ACCESS.contains("as_slice()") && ACCESS.contains("try_into()"));
    assert!(ACCESS.contains("policy.ensure_allowed(operation)?"));
    assert!(ACCESS.contains("pub fn purge_by_id"));
    assert!(LIB.contains("#[cfg(feature = \"crypto\")]\npub mod access;"));
    assert!(QUERY.contains("pub fn ensure_allowed"));
}

#[test]
fn drop_and_error_paths_keep_behavioral_evidence() {
    assert!(UOW.contains("impl Drop for InMemoryUnitOfWork"));
    assert!(UOW.contains("pub fn to_problem_json"));
    assert!(UOW.contains("fn translate_code"));
    assert!(ACCESS.contains("gated_access_helpers_are_observable") || ACCESS.contains("page_resolves_a_signed_offset"));
}
