//! Named SSRF profiles with bounded trusted internal CIDRs.
//!
//! The existing boolean [`SsrfPolicy`] remains unchanged so
//! its struct literals stay valid; this module adds the declared VLAN profile
//! by delegation, never by reimplementing the SSRF address table.

use core::net::IpAddr;
use core::str::FromStr;

use crate::error::SecurityError;
use crate::ssrf::SsrfPolicy;

fn mapped(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => {
            let mut bytes = [0_u8; 16];
            bytes[10] = 0xff;
            bytes[11] = 0xff;
            bytes[12..].copy_from_slice(&v4.octets());
            bytes
        }
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or_else(
            || v6.octets(),
            |v4| {
                let mut bytes = [0_u8; 16];
                bytes[10] = 0xff;
                bytes[11] = 0xff;
                bytes[12..].copy_from_slice(&v4.octets());
                bytes
            },
        ),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cidr {
    network: [u8; 16],
    prefix: u8,
}

impl Cidr {
    fn parse(text: &str) -> Result<Self, SecurityError> {
        let (address, prefix_text) = text
            .split_once('/')
            .ok_or(SecurityError::InvalidCidr)?;
        let mut network = match IpAddr::from_str(address) {
            Ok(IpAddr::V4(v4)) => {
                let mut bytes = [0_u8; 16];
                bytes[10] = 0xff;
                bytes[11] = 0xff;
                bytes[12..].copy_from_slice(&v4.octets());
                bytes
            }
            Ok(IpAddr::V6(v6)) => v6.octets(),
            Err(_) => return Err(SecurityError::InvalidCidr),
        };
        let host_prefix = prefix_text
            .parse::<u8>()
            .map_err(|_err| SecurityError::InvalidCidr)?;
        let prefix = match IpAddr::from_str(address) {
            Ok(IpAddr::V4(_)) if host_prefix <= 32 => host_prefix + 96,
            Ok(IpAddr::V6(_)) if host_prefix <= 128 => host_prefix,
            _ => return Err(SecurityError::InvalidCidr),
        };
        let full_bytes = usize::from(prefix / 8);
        let remainder = prefix % 8;
        if remainder != 0 {
            network[full_bytes] &= 0xff << (8 - remainder);
        }
        for byte in network.iter_mut().skip(full_bytes + usize::from(remainder != 0)) {
            *byte = 0;
        }
        Ok(Self { network, prefix })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        let candidate = mapped(ip);
        let full_bytes = usize::from(self.prefix / 8);
        if candidate[..full_bytes] != self.network[..full_bytes] {
            return false;
        }
        let remainder = self.prefix % 8;
        if remainder == 0 {
            return true;
        }
        let mask = 0xff << (8 - remainder);
        candidate[full_bytes] & mask == self.network[full_bytes] & mask
    }
}

/// Bounded, fallible set of trusted internal CIDRs.
///
/// # Examples
///
/// ```
/// # fn main() -> Result<(), orion_security::SecurityError> {
/// use orion_security::{SecurityError, TrustedCidrs};
///
/// let cidrs = TrustedCidrs::<64>::try_from(["10.0.0.0/8"].as_slice())?;
/// let address: core::net::IpAddr = "10.1.2.3"
///     .parse()
///     .map_err(|_| SecurityError::InvalidCidr)?;
/// assert!(cidrs.allows(address));
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TrustedCidrs<const N: usize = 256> {
    entries: [Cidr; N],
    len: usize,
}

/// The empty trusted set admits no peer.
///
/// # Examples
///
/// ```
/// use orion_security::TrustedCidrs;
///
/// assert_eq!(TrustedCidrs::<64>::default().len(), 0);
/// ```
impl<const N: usize> Default for TrustedCidrs<N> {
    fn default() -> Self {
        Self {
            entries: [Cidr {
                network: [0_u8; 16],
                prefix: 0,
            }; N],
            len: 0,
        }
    }
}

impl<const N: usize> TryFrom<&[&str]> for TrustedCidrs<N> {
    type Error = SecurityError;

    fn try_from(values: &[&str]) -> Result<Self, Self::Error> {
        if values.len() > N {
            return Err(SecurityError::TooManyCidrs);
        }
        let mut entries = [Cidr {
            network: [0_u8; 16],
            prefix: 0,
        }; N];
        for (slot, text) in entries.iter_mut().zip(values.iter().copied()) {
            *slot = Cidr::parse(text)?;
        }
        Ok(Self { entries, len: values.len() })
    }
}

impl<const N: usize> TrustedCidrs<N> {
    /// Returns `true` when `ip` is covered by any trusted CIDR.
    #[must_use]
    pub fn allows(&self, ip: IpAddr) -> bool {
        let canonical = mapped(ip);
        let canonical_ip = IpAddr::from(canonical);
        self.entries[..self.len].iter().any(|cidr| cidr.contains(canonical_ip))
    }

    /// Returns the number of accepted CIDRs.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no CIDR is registered.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Named outbound security profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SsrfProfile {
    /// Public-internet only; every private target is rejected.
    StrictPublic,
    /// Internal targets are allowed only inside the trusted CIDR set.
    Vlan,
}

/// A VLAN profile that delegates baseline SSRF checks to [`SsrfPolicy`].
///
/// # Examples
///
/// ```
/// # fn main() -> Result<(), orion_security::SecurityError> {
/// use orion_security::{SecurityError, TrustedCidrs, VlanSsrfPolicy};
///
/// let cidrs = TrustedCidrs::try_from(["10.0.0.0/8"].as_slice())?;
/// let policy = VlanSsrfPolicy::new(&cidrs);
/// let trusted: core::net::IpAddr = "10.1.2.3"
///     .parse()
///     .map_err(|_| SecurityError::InvalidCidr)?;
/// let public: core::net::IpAddr = "8.8.8.8"
///     .parse()
///     .map_err(|_| SecurityError::InvalidCidr)?;
/// policy.validate_ip(trusted)?;
/// assert!(policy.validate_ip(public).is_err());
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct VlanSsrfPolicy {
    base: SsrfPolicy,
    cidrs: TrustedCidrs,
}

impl VlanSsrfPolicy {
    /// Builds a VLAN policy whose baseline table still blocks IMDS and loopback.
    #[must_use]
    pub const fn new(cidrs: &TrustedCidrs) -> Self {
        Self {
            base: SsrfPolicy {
                allow_plain_http: true,
                allow_private_ips: true,
                allow_loopback: false,
            },
            cidrs: *cidrs,
        }
    }

    /// Returns the declared profile name.
    #[must_use]
    pub const fn profile(&self) -> SsrfProfile {
        SsrfProfile::Vlan
    }

    /// Validates `ip` against the baseline table and the trusted CIDR set.
    ///
    /// # Errors
    ///
    /// Returns [`SecurityError::SsrfBlocked`] for always-blocked addresses and
    /// for internal addresses outside the trusted CIDRs.
    pub fn validate_ip(&self, ip: IpAddr) -> Result<(), SecurityError> {
        self.base.validate_ip(ip)?;
        if self.cidrs.allows(ip) {
            Ok(())
        } else {
            Err(SecurityError::SsrfBlocked)
        }
    }
}

impl SsrfPolicy {
    /// Builds the declared VLAN profile from an existing baseline policy.
    #[must_use]
    pub const fn with_trusted_internal_cidrs(self, cidrs: &TrustedCidrs) -> VlanSsrfPolicy {
        VlanSsrfPolicy {
            base: SsrfPolicy {
                allow_plain_http: self.allow_plain_http,
                allow_private_ips: true,
                allow_loopback: false,
            },
            cidrs: *cidrs,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vlan_allows_only_trusted_internal_addresses() {
        let cidrs = TrustedCidrs::try_from(["10.0.0.0/8"].as_slice()).expect("cidr");
        let policy = SsrfPolicy::default().with_trusted_internal_cidrs(&cidrs);
        assert_eq!(policy.profile(), SsrfProfile::Vlan);
        assert!(policy.validate_ip("10.1.2.3".parse().expect("ip")).is_ok());
        assert!(policy.validate_ip("192.168.1.1".parse().expect("ip")).is_err());
        assert!(policy.validate_ip("8.8.8.8".parse().expect("ip")).is_err());
    }

    #[test]
    fn mapped_ipv6_matches_ipv4_cidr() {
        let cidrs: TrustedCidrs = TrustedCidrs::try_from(["10.0.0.0/8"].as_slice()).expect("cidr");
        assert!(cidrs.allows("::ffff:10.1.2.3".parse().expect("ip")));
    }

    #[test]
    fn imds_is_never_trusted() {
        let cidrs = TrustedCidrs::try_from(["169.254.0.0/16"].as_slice()).expect("cidr");
        let policy = VlanSsrfPolicy::new(&cidrs);
        assert_eq!(
            policy.validate_ip("169.254.169.254".parse().expect("ip")),
            Err(SecurityError::SsrfBlocked)
        );
    }

    #[test]
    fn malformed_cidr_sets_are_rejected_and_oversized_sets_accepted() {
        assert_eq!(
            TrustedCidrs::<64>::try_from(["10.0.0.0/33"].as_slice()),
            Err(SecurityError::InvalidCidr)
        );
        assert_eq!(
            TrustedCidrs::<64>::try_from(["1.0.0.0/8"; 65].as_slice()),
            Err(SecurityError::TooManyCidrs),
            "explicit capacity of 64 rejects the 65th entry"
        );
        let wide = TrustedCidrs::<128>::try_from(["1.0.0.0/8"; 65].as_slice()).expect("caller-chosen capacity");
        assert_eq!(wide.len(), 65);
    }

    #[test]
    fn trusted_cidrs_accept_more_than_sixty_four_entries() {
        use alloc::format;
        use alloc::string::String;
        use alloc::vec::Vec;
        let values: Vec<String> = (0..100).map(|i| format!("10.0.{i}.0/24")).collect();
        let refs: Vec<&str> = values.iter().map(String::as_str).collect();
        let cidrs = TrustedCidrs::<128>::try_from(refs.as_slice()).expect("caller-chosen capacity");
        assert_eq!(cidrs.len(), 100);
        assert!(cidrs.allows("10.0.42.7".parse().expect("ip")));
    }
}
