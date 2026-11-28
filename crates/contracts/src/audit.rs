//! Zero-PII security audit event taxonomy.

use crate::context::CorrelationId;
use crate::types::Timestamp;

/// Non-PII security audit event classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SecurityAuditKind {
    /// Authentication succeeded.
    AuthSuccess,
    /// Authentication failed.
    AuthFailure,
    /// Authorization guard denied access.
    GuardDenied,
    /// Active session was revoked.
    SessionRevoked,
    /// Rate limit or quota was exceeded.
    RateLimitExceeded,
    /// Outbound SSRF policy blocked a target.
    SsrfBlocked,
    /// Principal privilege level changed.
    PrivilegeChange,
    /// Runtime configuration was reloaded.
    ConfigReloaded,
}

/// Zero-PII security audit record suitable for tamper-evident digest chains.
///
/// Contains no raw usernames, emails, IP addresses, or secrets; subjects are
/// represented solely by opaque 32-byte cryptographic hashes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SecurityAuditEvent {
    /// Event category.
    pub kind: SecurityAuditKind,
    /// Event occurrence timestamp.
    pub timestamp: Timestamp,
    /// Request correlation identifier.
    pub correlation_id: CorrelationId,
    /// Opaque SHA-256 subject digest (zero PII).
    pub subject_digest: [u8; 32],
    /// Static machine-readable reason code.
    pub reason_code: &'static str,
}

impl SecurityAuditEvent {
    /// Constructs a new zero-PII [`SecurityAuditEvent`].
    pub const fn new(
        kind: SecurityAuditKind,
        timestamp: Timestamp,
        correlation_id: CorrelationId,
        subject_digest: [u8; 32],
        reason_code: &'static str,
    ) -> Self {
        Self {
            kind,
            timestamp,
            correlation_id,
            subject_digest,
            reason_code,
        }
    }
}
