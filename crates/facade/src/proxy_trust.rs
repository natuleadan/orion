//! Trusted-proxy CIDR resolution shared by sanitization, dispatch and admission.
//!
//! The static set is parsed once when policies are assembled; the live slot
//! carries the list and its parsed form under one lock so a reload swaps both
//! atomically and long-lived connections observe the new set.

use std::borrow::Cow;
use std::net::IpAddr;

use orion_security::TrustedCidrs;

use crate::route_policies::RoutePolicies;

/// Cumulative trust level for proxy peer ranges (opt-in shorthand
/// merged into the trusted CIDR set; higher levels include lower ones).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum TrustScope {
    /// No shorthand ranges trusted.
    #[default]
    DenyAll,
    /// Local loopback peers qualify as trusted proxies.
    LoopbackOnly,
    /// Loopback plus RFC 1918 / unique-local and link-local peers.
    PrivateNetworks,
    /// All shorthand ranges.
    AllRanges,
}

/// Forwarded-header trust for Unix-socket peers (credentials still
/// gate admission; this only governs header trust).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnixForwarding {
    /// Ignore forwarded headers from Unix-socket peers.
    #[default]
    Ignore,
    /// Honor forwarded headers from credentialed Unix-socket peers.
    Trust,
}

/// Opt-in trust configuration for proxy peers, merged into the trusted set.
///
/// Ranges are selected by independent flags: a
/// config may trust private ranges without loopback, or link-local
/// alone. [`ProxyTrustConfig::scope`] derives the cumulative ladder
/// view for callers that speak in levels.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ProxyTrustConfig {
    flags: u8,
}

#[expect(dead_code, reason = "flag constructors exercised across builder feature sets")]
impl ProxyTrustConfig {
    /// Accepts forwarded headers from loopback peers.
    pub(crate) const LOOPBACK: u8 = 1 << 0;
    /// Trust RFC 1918 / unique-local peers.
    pub(crate) const PRIVATE: u8 = 1 << 1;
    /// Link-local peers qualify as trusted proxies.
    pub(crate) const LINK_LOCAL: u8 = 1 << 2;
    /// Trust forwarded headers on Unix-socket peers.
    pub(crate) const UNIX_SOCKET: u8 = 1 << 3;

    /// Builds a config from raw flag bits.
    #[must_use]
    pub(crate) const fn from_flags(flags: u8) -> Self {
        Self { flags }
    }

    /// Adds one flag bit.
    #[must_use]
    pub(crate) const fn with_flag(mut self, flag: u8) -> Self {
        self.flags |= flag;
        self
    }

    /// Returns a config at the given cumulative trust `scope`
    /// (adapter: the level expands to its constituent flags).
    #[must_use]
    pub(crate) const fn with_scope(mut self, scope: TrustScope) -> Self {
        // The cumulative scope replaces only the range flags; the
        // Unix-socket bit is an independent axis and survives.
        let unix = self.flags & Self::UNIX_SOCKET;
        self.flags = match scope {
            TrustScope::DenyAll => 0,
            TrustScope::LoopbackOnly => Self::LOOPBACK,
            TrustScope::PrivateNetworks | TrustScope::AllRanges => Self::LOOPBACK | Self::PRIVATE | Self::LINK_LOCAL,
        } | unix;
        self
    }

    /// Returns a config with the given Unix-socket forwarding posture.
    #[must_use]
    pub(crate) const fn with_unix(mut self, forwarding: UnixForwarding) -> Self {
        if matches!(forwarding, UnixForwarding::Trust) {
            self.flags |= Self::UNIX_SOCKET;
        } else {
            self.flags &= !Self::UNIX_SOCKET;
        }
        self
    }

    /// Derived cumulative level implied by the independent flags.
    #[must_use]
    pub(crate) const fn scope(self) -> TrustScope {
        if self.flags & Self::PRIVATE != 0 || self.flags & Self::LINK_LOCAL != 0 {
            if self.flags & Self::LOOPBACK != 0 && self.flags & Self::PRIVATE != 0 && self.flags & Self::LINK_LOCAL != 0 {
                TrustScope::AllRanges
            } else {
                TrustScope::PrivateNetworks
            }
        } else if self.flags & Self::LOOPBACK != 0 {
            TrustScope::LoopbackOnly
        } else {
            TrustScope::DenyAll
        }
    }

    /// Returns `true` when loopback ranges are trusted.
    #[must_use]
    pub(crate) const fn include_loopback_ranges(self) -> bool {
        self.flags & Self::LOOPBACK != 0
    }

    /// Returns `true` when private ranges are trusted.
    #[must_use]
    pub(crate) const fn include_private_ranges(self) -> bool {
        self.flags & Self::PRIVATE != 0
    }

    /// Returns `true` when link-local ranges are trusted.
    #[must_use]
    pub(crate) const fn include_link_local_ranges(self) -> bool {
        self.flags & Self::LINK_LOCAL != 0
    }

    /// Returns `true` when Unix-socket forwarded headers are trusted.
    #[must_use]
    pub(crate) const fn include_unix_socket(self) -> bool {
        self.flags & Self::UNIX_SOCKET != 0
    }
}

/// Shared live trusted-proxy slot: the CIDR list and its parsed form under
/// one lock, swapped atomically by the reload callback.
pub(crate) type LiveTrustedProxies = std::sync::Arc<std::sync::RwLock<(Vec<String>, TrustedCidrs)>>;

/// Parses a proxy CIDR list once; an invalid list, or one longer than the
/// `TrustedCidrs` default capacity (256), parses to the empty set (fail-closed: trust nobody).
pub(crate) fn parse_trusted_cidrs(list: &[String]) -> TrustedCidrs {
    let refs: Vec<&str> = list.iter().map(String::as_str).collect();
    TrustedCidrs::try_from(refs.as_slice()).unwrap_or_default()
}

/// Header names that must never be honored as the forwarded-for header.
const RESERVED_PROXY_HEADERS: [&str; 9] = [
    "host",
    "authorization",
    "content-length",
    "content-type",
    "x-real-ip",
    "transfer-encoding",
    "connection",
    "cookie",
    "set-cookie",
];

/// Returns `true` when `name` is a syntactically valid HTTP header name
/// and not reserved for another role on the request.
pub(crate) fn valid_proxy_header_name(name: &str) -> bool {
    !name.is_empty()
        && !RESERVED_PROXY_HEADERS.iter().any(|reserved| name.eq_ignore_ascii_case(reserved))
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'))
}

/// Returns `true` when `peer` is a trusted proxy for `policies`.
/// Synthetic peers with port `0` (serverless loopback) are never trusted,
/// so loopback trust shorthands cannot be spoofed through them.
pub(crate) fn peer_is_trusted(peer: std::net::SocketAddr, policies: &RoutePolicies) -> bool {
    peer.port() != 0 && is_trusted_proxy(peer.ip(), &trusted_cidrs(policies))
}

/// Returns the forwarded-for header name honored from trusted proxies.
pub(crate) fn proxy_header_name(policies: &RoutePolicies) -> &str {
    policies.proxy_header.as_deref().filter(|name| !name.is_empty()).unwrap_or("x-forwarded-for")
}

fn builtin_trust_ranges(policies: &RoutePolicies) -> Vec<String> {
    let mut ranges: Vec<String> = Vec::new();
    let flags = &policies.proxy_trust;
    if flags.include_loopback_ranges() {
        ranges.extend([String::from("127.0.0.0/8"), String::from("::1/128")]);
    }
    if flags.include_private_ranges() {
        ranges.extend([
            String::from("10.0.0.0/8"),
            String::from("172.16.0.0/12"),
            String::from("192.168.0.0/16"),
            String::from("fc00::/7"),
        ]);
    }
    if flags.include_link_local_ranges() {
        ranges.extend([String::from("169.254.0.0/16"), String::from("fe80::/10")]);
    }
    ranges
}

/// Returns the trusted CIDRs in force: the live pair when a live slot is
/// mounted, otherwise the pre-parsed static set. Opt-in trust shorthands
/// (loopback/private/link-local) are merged on top of the configured list.
pub(crate) fn trusted_cidrs(policies: &RoutePolicies) -> Cow<'_, TrustedCidrs> {
    let wants_builtins = policies.proxy_trust.include_loopback_ranges() || policies.proxy_trust.include_private_ranges() || policies.proxy_trust.include_link_local_ranges();
    if let Some(live) = &policies.live_trusted_proxies
        && let Ok(guard) = live.read()
    {
        if !wants_builtins {
            return Cow::Owned(guard.1);
        }
        let mut merged = guard.0.clone();
        merged.extend(builtin_trust_ranges(policies));
        return Cow::Owned(parse_trusted_cidrs(&merged));
    }
    if wants_builtins {
        let mut merged = policies.trusted_proxies.clone();
        merged.extend(builtin_trust_ranges(policies));
        return Cow::Owned(parse_trusted_cidrs(&merged));
    }
    // Defensive fallback for literals that set only the source list: parse
    // on the fly instead of silently trusting nobody.
    if policies.trusted_cidrs.is_empty() && !policies.trusted_proxies.is_empty() {
        return Cow::Owned(parse_trusted_cidrs(&policies.trusted_proxies));
    }
    Cow::Borrowed(&policies.trusted_cidrs)
}

/// Returns `true` when `peer` falls inside the trusted CIDRs.
pub(crate) fn is_trusted_proxy(peer: IpAddr, cidrs: &TrustedCidrs) -> bool {
    cidrs.allows(peer)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{Arc, RwLock};

    use super::{is_trusted_proxy, parse_trusted_cidrs, trusted_cidrs};
    use crate::route_policies::RoutePolicies;

    #[test]
    fn live_pair_update_is_visible_through_pre_cloned_policies() {
        let live = Arc::new(RwLock::new((Vec::new(), parse_trusted_cidrs(&[]))));
        let policies = RoutePolicies {
            live_trusted_proxies: Some(Arc::clone(&live)),
            ..RoutePolicies::default()
        };
        let peer = IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3));
        assert!(!is_trusted_proxy(peer, &trusted_cidrs(&policies)), "empty live set trusts nobody");
        // The reload callback writes the pair under the same lock; the
        // policies value above shares the Arc, exactly like a connection
        // that cloned its policies at accept time.
        let list = vec![String::from("10.0.0.0/8")];
        {
            let mut guard = live.write().expect("live lock");
            *guard = (list.clone(), parse_trusted_cidrs(&list));
        }
        assert!(is_trusted_proxy(peer, &trusted_cidrs(&policies)), "pre-existing policies see the reloaded set");
    }

    #[test]
    fn invalid_list_parses_to_empty_set() {
        let cidrs = parse_trusted_cidrs(&[String::from("not-a-cidr")]);
        assert_eq!(cidrs.len(), 0, "invalid entries trust nobody");
    }

    #[test]
    fn sixty_five_proxy_cidrs_do_not_collapse_to_empty() {
        let list: Vec<String> = (0..65_u32).map(|i| format!("10.{i}.0.0/16")).collect();
        assert_eq!(parse_trusted_cidrs(&list).len(), 65, "lists above the old 64 cap parse fully");
    }

}
