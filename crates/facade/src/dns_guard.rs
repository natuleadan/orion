//! Post-resolution SSRF guard shared by outbound clients.
//!
//! Every resolved address is checked and every rejection is recorded in the
//! neutral audit log before a connection is attempted.

use std::net::SocketAddr;

use orion_contracts::DomainError;
use orion_security::SsrfPolicy;

use crate::audit_bridge::AuditBridge;

/// Validates all resolved addresses against `policy` and audits each rejection.
///
/// # Errors
///
/// Returns [`DomainError`] with `SEC_SSRF_BLOCKED` if any address is forbidden.
///
/// # Examples
///
/// ```
/// use std::net::SocketAddr;
///
/// use orion_facade::{AuditBridge, dns_guard::validate_resolved};
/// use orion_security::SsrfPolicy;
///
/// let policy = SsrfPolicy {
///     allow_plain_http: true,
///     allow_private_ips: false,
///     allow_loopback: false,
/// };
/// let audit = AuditBridge::new();
/// let address = SocketAddr::from(([8, 8, 8, 8], 80));
/// assert!(validate_resolved(&[address], &policy, &audit).is_ok());
/// ```
pub fn validate_resolved(
    addresses: &[SocketAddr],
    policy: &SsrfPolicy,
    audit: &AuditBridge,
) -> Result<(), DomainError> {
    let mut blocked = None;
    for address in addresses {
        if let Err(error) = policy.validate_ip(address.ip()) {
            audit.record_ssrf_block(&address.to_string(), "ssrf_address_rejected");
            if blocked.is_none() {
                blocked = Some(error);
            }
        }
    }
    match blocked {
        Some(error) => Err(DomainError::from(error)),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_address_is_validated_not_only_the_first() {
        let policy = SsrfPolicy {
            allow_plain_http: true,
            allow_private_ips: false,
            allow_loopback: false,
        };
        let audit = AuditBridge::new();
        let public = SocketAddr::from(([8, 8, 8, 8], 80));
        let private = SocketAddr::from(([127, 0, 0, 1], 8080));
        assert!(validate_resolved(&[public], &policy, &audit).is_ok());
        let error = validate_resolved(&[public, private], &policy, &audit).unwrap_err();
        assert_eq!(error.code(), "SEC_SSRF_BLOCKED");
        assert_eq!(audit.records().len(), 1);
    }
}
