//! Zero-PII, tamper-evident structured security audit log.

use orion_contracts::{SecurityAuditEvent, SecurityAuditKind};
use orion_crypto::{CryptoError, DigestChain, sha256};
use orion_security::escape_log_value;

use crate::RuntimeError;
use crate::events::TopicBus;

const AUDIT_TOPIC: &str = "security.audit";
const DOMAIN: &[u8] = b"orion-security-audit-v1";

/// Emits escaped audit lines to the bus and chains the exact bytes emitted.
#[derive(Debug, Clone)]
pub struct SecurityAuditLog {
    chain: DigestChain,
    genesis: [u8; 32],
    records: Vec<Vec<u8>>,
}

impl Default for SecurityAuditLog {
    fn default() -> Self {
        Self::new()
    }
}

impl SecurityAuditLog {
    /// Creates a log with a domain-separated genesis digest.
    #[must_use]
    pub fn new() -> Self {
        Self {
            chain: DigestChain::with_domain(DOMAIN),
            genesis: sha256(DOMAIN),
            records: Vec::new(),
        }
    }

    /// Records an audit event, publishing the same bytes that are chained.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError`] when the bus cannot accept a publication; no
    /// digest or record is committed in that case.
    pub fn record(
        &mut self,
        bus: &mut TopicBus,
        event: &SecurityAuditEvent,
        detail: &str,
    ) -> Result<[u8; 32], RuntimeError> {
        if let Some(blocker) = bus.publish_blocker(AUDIT_TOPIC) {
            return Err(blocker);
        }
        let ts = format!(
            "{}.{:09}",
            event.timestamp.seconds(),
            event.timestamp.nanos()
        );
        let cid = format!("{:?}", event.correlation_id.get());
        let subject = hex(&event.subject_digest);
        let reason = reason_code(event.reason_code);
        let detail_hash = neutral(detail);
        let line = format_audit_line(&[
            ("event", kind_code(event.kind)),
            ("ts", &ts),
            ("cid", &cid),
            ("subject", &subject),
            ("reason", &reason),
            ("detail", &detail_hash),
        ]);
        bus.publish(AUDIT_TOPIC, line.as_bytes())?;
        let mut staged = self.chain;
        let head = staged.append(line.as_bytes());
        self.chain = staged;
        self.records.push(line.into_bytes());
        Ok(head)
    }

    /// Returns the bytes published and chained, in order.
    #[must_use]
    pub fn records(&self) -> &[Vec<u8>] {
        &self.records
    }

    /// Returns the current chain head.
    #[must_use]
    pub const fn head(&self) -> [u8; 32] {
        self.chain.head()
    }

    /// Returns the number of chained records.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.chain.len()
    }

    /// Returns `true` while no record has been chained.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.chain.is_empty()
    }

    /// Returns the domain-separated genesis digest.
    #[must_use]
    pub const fn genesis(&self) -> [u8; 32] {
        self.genesis
    }

    /// Verifies that `records` were chained into the current head.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::ChainTampered`] if any byte was altered or reordered.
    pub fn verify(&self, records: &[Vec<u8>]) -> Result<(), CryptoError> {
        DigestChain::verify_all(
            self.genesis,
            records.iter().map(Vec::as_slice),
            self.chain.head(),
        )
    }
}

/// Joins pre-neutralized fields with values escaped but not redacted.
fn format_audit_line(fields: &[(&str, &str)]) -> String {
    let mut line = String::new();
    for (index, (key, value)) in fields.iter().enumerate() {
        if index > 0 {
            line.push(' ');
        }
        line.push_str(key);
        line.push('=');
        line.push_str(&escape_log_value(value));
    }
    line
}

fn kind_code(kind: SecurityAuditKind) -> &'static str {
    match kind {
        SecurityAuditKind::AuthSuccess => "auth_success",
        SecurityAuditKind::AuthFailure => "auth_failure",
        SecurityAuditKind::AccessRefused => "access_refused",
        SecurityAuditKind::SessionRevoked => "session_revoked",
        SecurityAuditKind::RateLimitExceeded => "rate_limit_exceeded",
        SecurityAuditKind::SsrfBlocked => "ssrf_blocked",
        SecurityAuditKind::PrivilegeChange => "privilege_change",
        SecurityAuditKind::ConfigReloaded => "config_reloaded",
        _ => "unknown",
    }
}

fn reason_code(code: &str) -> String {
    const KNOWN: [&str; 12] = [
        "GUARD_DENIED",
        "AUTH_FAILURE",
        "AUTH_SUCCESS",
        "SESSION_REVOKED",
        "RATE_LIMITED",
        "SSRF_BLOCKED",
        "PRIVILEGE_CHANGE",
        "CONFIG_RELOADED",
        "TOCTOU_REPLAY",
        "SIGNATURE_REJECTED",
        "QUOTA_EXCEEDED",
        "PIN_MISMATCH",
    ];
    if KNOWN.contains(&code) {
        code.to_owned()
    } else {
        neutral(code)
    }
}

fn neutral(value: &str) -> String {
    hex(&sha256(value.as_bytes()))
}

fn hex(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in bytes {
        out.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0'));
    }
    out
}
