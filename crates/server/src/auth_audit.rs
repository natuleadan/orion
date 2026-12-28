//! Zero-PII audit recording for authentication failures.

use orion_contracts::SecurityAuditKind;

use orion_runtime::audit_bridge::AuditBridge;

/// Records a hashed subject and a static reason code for an auth failure.
///
/// The raw subject is hashed by [`AuditBridge`] and never written to the log.
///
/// # Examples
///
/// ```
/// use orion_runtime::audit_bridge::AuditBridge;
/// use orion_server::record_auth_failure;
///
/// let audit = AuditBridge::new();
/// record_auth_failure(&audit, "alice@example.test", "invalid_password");
/// assert_eq!(audit.records().len(), 1);
/// ```
pub fn record_auth_failure(audit: &AuditBridge, subject: &str, detail: &str) {
    audit.record(
        SecurityAuditKind::AuthFailure,
        subject,
        "AUTH_FAILURE",
        detail,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_failure_is_chained_without_raw_subject() {
        let audit = AuditBridge::new();
        record_auth_failure(&audit, "alice@example.test", "invalid_password");
        let records = audit.records();
        assert_eq!(records.len(), 1);
        assert!(audit.head().is_some());
        let line = String::from_utf8_lossy(&records[0]);
        assert!(!line.contains("alice@example.test"));
        assert!(line.contains("event=auth_failure"), "{line}");
    }
}
