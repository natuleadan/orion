//! Post-resolution SSRF guard shared by outbound clients.
//!
//! Every resolved address is checked and every rejection is recorded in the
//! neutral audit log before a connection is attempted.

use std::net::SocketAddr;

use orion_contracts::DomainError;
use orion_security::{SsrfPolicy, VlanSsrfPolicy};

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
/// use orion_runtime::{AuditBridge, dns_guard::validate_resolved};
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

/// Upstream address policy for the HTTP proxy adapter. The variant name
/// is the enforcement: there is no way to construct a `PublicOnly` policy
/// that admits loopback or private addresses.
#[derive(Debug, Clone)]
#[non_exhaustive]
#[expect(clippy::large_enum_variant, reason = "Vlan policy carries its CIDR set by value")]
pub enum ProxyUpstreamPolicy {
    /// Only globally routable addresses (no loopback, no private ranges).
    PublicOnly,
    /// Loopback and private addresses only (local sidecar upstreams);
    /// public addresses are rejected. Link-local/IMDS stays blocked.
    SidecarLoopback,
    /// Only addresses inside the trusted VLAN CIDRs (public rejected).
    Vlan(VlanSsrfPolicy),
}

fn is_public_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_unspecified()
                || (o[0] == 100 && (o[1] & 0xc0) == 0x40)
                || o == [192, 0, 2, o[3]]
                || (o[0] == 198 && (o[1] & 0xfe) == 0x12)
                || o[0] >= 240)
        }
        std::net::IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
                || (v6.segments()[0] == 0x2001 && v6.segments()[1] == 0x0db8))
        }
    }
}

/// Validates every resolved address against a [`ProxyUpstreamPolicy`],
/// dispatching per variant. Any single blocked address rejects the set.
///
/// # Errors
///
/// Returns [`DomainError`] with `SEC_SSRF_BLOCKED` if any address is
/// forbidden by the policy variant.
pub fn validate_resolved_policy(
    addresses: &[SocketAddr],
    policy: &ProxyUpstreamPolicy,
    audit: &AuditBridge,
) -> Result<(), DomainError> {
    match policy {
        ProxyUpstreamPolicy::PublicOnly => {
            validate_resolved(addresses, &SsrfPolicy::default(), audit)
        }
        ProxyUpstreamPolicy::SidecarLoopback => {
            let sidecar = SsrfPolicy {
                allow_plain_http: true,
                allow_private_ips: true,
                allow_loopback: true,
            };
            validate_resolved(addresses, &sidecar, audit)?;
            for address in addresses {
                if is_public_ip(address.ip()) {
                    audit.record_ssrf_block(&address.to_string(), "ssrf_address_rejected");
                    return Err(DomainError::new(
                        orion_contracts::ErrorKind::Forbidden,
                        "SEC_SSRF_BLOCKED",
                        "upstream address is public under a sidecar-only policy",
                    ));
                }
            }
            Ok(())
        }
        ProxyUpstreamPolicy::Vlan(vlan) => {
            let mut blocked = None;
            for address in addresses {
                if let Err(error) = vlan.validate_ip(address.ip()) {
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

#[cfg(test)]
mod policy_tests {
    use super::*;

    fn addr(ip: &str, port: u16) -> std::net::SocketAddr {
        format!("{ip}:{port}").parse().expect("addr parses")
    }

    #[test]
    fn proxy_policy_variants_enforce_their_names() {
        let audit = AuditBridge::new();
        let public = addr("8.8.8.8", 80);
        let loopback = addr("127.0.0.1", 80);
        let private = addr("10.0.0.5", 80);
        let imds = addr("169.254.169.254", 80);

        // PublicOnly admits publics, rejects loopback/private anywhere in the set.
        assert!(validate_resolved_policy(&[public], &ProxyUpstreamPolicy::PublicOnly, &audit).is_ok());
        assert!(validate_resolved_policy(&[public, loopback], &ProxyUpstreamPolicy::PublicOnly, &audit).is_err(), "mixed set rejected as a whole");
        assert!(validate_resolved_policy(&[private], &ProxyUpstreamPolicy::PublicOnly, &audit).is_err());

        // SidecarLoopback admits loopback/private, rejects publics and IMDS.
        assert!(validate_resolved_policy(&[loopback, private], &ProxyUpstreamPolicy::SidecarLoopback, &audit).is_ok());
        assert!(validate_resolved_policy(&[public], &ProxyUpstreamPolicy::SidecarLoopback, &audit).is_err(), "public rejected under sidecar");
        assert!(validate_resolved_policy(&[imds], &ProxyUpstreamPolicy::SidecarLoopback, &audit).is_err(), "IMDS always blocked");

        // Vlan admits only trusted CIDRs.
        let cidrs = orion_security::TrustedCidrs::try_from(["10.0.0.0/8"].as_slice()).expect("cidrs");
        let vlan = ProxyUpstreamPolicy::Vlan(VlanSsrfPolicy::new(&cidrs));
        assert!(validate_resolved_policy(&[private], &vlan, &audit).is_ok());
        assert!(validate_resolved_policy(&[public], &vlan, &audit).is_err(), "public rejected under VLAN");
        assert!(validate_resolved_policy(&[loopback], &vlan, &audit).is_err(), "loopback outside the VLAN CIDRs rejected");
        assert!(validate_resolved_policy(&[imds], &vlan, &audit).is_err());
    }
}
