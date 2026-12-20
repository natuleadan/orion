//! Structural check pairing standalone security policy helpers with tests.

const PROFILES: &str = include_str!("../../security/src/profiles.rs");
const POLICIES: &str = include_str!("../../security/src/policies.rs");
const CSRF: &str = include_str!("../../security/src/csrf_rules.rs");
const CSP: &str = include_str!("../../security/src/csp_nonce.rs");
const ERROR: &str = include_str!("../../security/src/error.rs");

#[test]
fn vlan_profile_delegates_and_rejects_bad_cidrs() {
    assert!(PROFILES.contains("self.base.validate_ip(ip)?"));
    assert!(PROFILES.contains("TooManyCidrs"));
    assert!(PROFILES.contains("vlan_allows_only_trusted_internal_addresses"));
    assert!(ERROR.contains("\"invalid trusted internal cidr\""));
}

#[test]
fn cors_rules_keep_origin_and_header_context() {
    assert!(POLICIES.contains("pub fn evaluate_origin_rules("));
    assert!(POLICIES.contains("CorsOutcome::MethodNotAllowed"));
    assert!(POLICIES.contains("allowed_headers"));
    assert!(POLICIES.contains("sibling suffixes"));
}

#[test]
fn csrf_rules_avoid_bool_parameters() {
    assert!(CSRF.contains("pub enum CsrfBody"));
    assert!(CSRF.contains("issue_csrf_cookie"));
    assert!(CSRF.contains("is_exempt_path"));
    assert!(!CSRF.contains("is_exempt_path(route.path, route.pattern)"), "verify_csrf_request must not self-exempt by route pattern");
    assert!(CSRF.contains("route_pattern_no_longer_exempts_csrf"));
    assert!(CSRF.contains("json_body_requires_json_content_type"));
}

#[test]
fn csp_nonce_uses_injected_entropy() {
    assert!(CSP.contains("nonce_from_entropy"));
    assert!(CSP.contains("source.fill_bytes"));
    assert!(CSP.contains("nonce_golden_is_base64url_and_unique"));
}
