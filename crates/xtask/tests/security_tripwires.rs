//! Structural check pairing facade ingress helpers with their behavioral tests.

const DNS_GUARD: &str = include_str!("../../runtime/src/dns_guard.rs");
const HEADER_SANITIZE: &str = include_str!("../../server/src/header_sanitize.rs");
const AUTH_AUDIT: &str = include_str!("../../server/src/auth_audit.rs");
const WEBHOOK_INGRESS: &str = include_str!("../../server/src/webhook_ingress.rs");
const CLIENT: &str = include_str!("../../client/src/client.rs");
const CLIENT_FETCH: &str = include_str!("../../client/src/client_fetch.rs");

#[test]
fn post_dns_guard_is_reached_from_the_outbound_client() {
    assert!(DNS_GUARD.contains("pub fn validate_resolved"));
    assert!(DNS_GUARD.contains("record_ssrf_block"));
    assert!(CLIENT.contains("dns_guard::validate_resolved"));
    // The guard is reached either through the `validate_addresses`
    // method or directly in the shared blocking fetch helper.
    assert!(
        CLIENT_FETCH.contains("self.validate_addresses(&addresses)?")
            || CLIENT.contains("dns_guard::validate_resolved(&addresses, &policy, audit)?")
    );
    assert!(DNS_GUARD.contains("every_address_is_validated_not_only_the_first"));
}

#[test]
fn inbound_headers_strip_untrusted_forwarding_sources() {
    assert!(HEADER_SANITIZE.contains("strip_untrusted_headers(headers, trust)"));
    assert!(HEADER_SANITIZE.contains("ProxyTrust::Untrusted"));
    assert!(HEADER_SANITIZE.contains("untrusted_forwarding_headers_are_removed"));
}

#[test]
fn auth_failure_uses_the_neutral_reason_code() {
    assert!(AUTH_AUDIT.contains("SecurityAuditKind::AuthFailure"));
    assert!(AUTH_AUDIT.contains("\"AUTH_FAILURE\""));
    assert!(AUTH_AUDIT.contains("auth_failure_is_chained_without_raw_subject"));
}

#[test]
fn webhook_ingress_checks_both_freshness_bounds() {
    assert!(WEBHOOK_INGRESS.contains("verify_webhook_signature"));
    assert!(WEBHOOK_INGRESS.contains("checked_sub"));
    assert!(WEBHOOK_INGRESS.contains("checked_add"));
    assert!(WEBHOOK_INGRESS.contains("event_ts_ms < lower || event_ts_ms > upper"));
    assert!(WEBHOOK_INGRESS.contains("-300_001"));
    assert!(WEBHOOK_INGRESS.contains("freshness_window_has_two_independent_bounds"));
}
