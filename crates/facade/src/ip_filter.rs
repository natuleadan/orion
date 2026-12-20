//! Opt-in inbound IP admission filtering (allow/deny CIDR lists).
//!
//! Enforced once at the top of early dispatch, after rewrites and
//! header sanitization: the judged address is recomputed with a strict
//! trusted-proxy walk (never a raw forwarded header), probes are always
//! exempt, and Unix-socket peers are judged by admission policy rather
//! than by their synthetic loopback address. The separate admin
//! listener is not covered by this filter.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use orion_contracts::{DomainError, ErrorKind, PeerCredentials};

use std::collections::BTreeMap;

use crate::proxy_trust::{is_trusted_proxy, trusted_cidrs};
use crate::route_policies::RoutePolicies;

/// Which address the filter judges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum ClientIpSource {
    /// Effective client IP via the trusted-proxy walk (default).
    #[default]
    Effective,
    /// The connecting peer address as-is, ignoring forwarded headers.
    Peer,
}

/// How Unix-socket peers (no meaningful client IP) are admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum UnixSocketAdmission {
    /// Refuse Unix-socket requests (default).
    #[default]
    Deny,
    /// Admit Unix-socket requests (their UID/GID allowlist already ran).
    Allow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpNet {
    V4 { network: u32, prefix: u8 },
    V6 { network: u128, prefix: u8 },
}

impl IpNet {
    fn parse(entry: &str) -> Result<Self, DomainError> {
        let invalid = || {
            DomainError::new(
                ErrorKind::InvalidInput,
                "IP_FILTER_INVALID",
                "ip filter entry must be a bare IP or CIDR literal",
            )
        };
        if entry.trim() != entry || entry.is_empty() {
            return Err(invalid());
        }
        let (addr_text, prefix_len) = match entry.split_once('/') {
            Some((addr, prefix)) => {
                let parsed = prefix
                    .parse::<u32>()
                    .map_err(|_err| invalid())?;
                (addr, Some(parsed))
            }
            None => (entry, None),
        };
        let addr: IpAddr = addr_text.parse().map_err(|_err| invalid())?;
        let (addr, prefix_len) = fold_mapped(addr, prefix_len)?;
        match (addr, prefix_len) {
            (IpAddr::V4(v4), prefix) => {
                let prefix = prefix.unwrap_or(32);
                if prefix > 32 {
                    return Err(invalid());
                }
                let network = u32::from(v4);
                let host_bits = mask_v4(prefix);
                if network & !host_bits != 0 {
                    return Err(invalid());
                }
                Ok(Self::V4 { network, prefix: u8::try_from(prefix).unwrap_or(32) })
            }
            (IpAddr::V6(v6), prefix) => {
                let prefix = prefix.unwrap_or(128);
                if prefix > 128 {
                    return Err(invalid());
                }
                let network = u128::from(v6);
                let host_bits = mask_v6(prefix);
                if network & !host_bits != 0 {
                    return Err(invalid());
                }
                Ok(Self::V6 { network, prefix: u8::try_from(prefix).unwrap_or(128) })
            }
        }
    }

    fn contains(&self, candidate: IpAddr) -> bool {
        match (*self, normalize_candidate(candidate)) {
            (Self::V4 { network, prefix }, IpAddr::V4(v4)) => {
                (u32::from(v4) & mask_v4(u32::from(prefix))) == network
            }
            (Self::V6 { network, prefix }, IpAddr::V6(v6)) => {
                (u128::from(v6) & mask_v6(u32::from(prefix))) == network
            }
            _ => false,
        }
    }
}

const fn mask_v4(prefix: u32) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

const fn mask_v6(prefix: u32) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

/// Folds an IPv4-mapped IPv6 address to IPv4. Mapped CIDR prefixes
/// below /96 are rejected by the caller via the folded length check.
fn fold_mapped(addr: IpAddr, prefix: Option<u32>) -> Result<(IpAddr, Option<u32>), DomainError> {
    if let IpAddr::V6(v6) = addr
        && let Some(v4) = v6.to_ipv4_mapped()
    {
        let folded = match prefix {
            None => None,
            Some(p) if p >= 96 => Some(p - 96),
            Some(_) => {
                return Err(DomainError::new(
                    ErrorKind::InvalidInput,
                    "IP_FILTER_INVALID",
                    "mapped ipv6 prefix below /96 is not accepted",
                ));
            }
        };
        return Ok((IpAddr::V4(v4), folded));
    }
    Ok((addr, prefix))
}

fn normalize_candidate(candidate: IpAddr) -> IpAddr {
    match candidate {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        other @ IpAddr::V4(_) => other,
    }
}

/// Inbound IP admission policy: deny wins, then allow, then the
/// allowlist default (non-empty allowlist denies the unmatched).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct IpFilterPolicy {
    allowed: Vec<IpNet>,
    denied: Vec<IpNet>,
    source: ClientIpSource,
    unix: UnixSocketAdmission,
    prefixes: Vec<String>,
}

impl IpFilterPolicy {
    /// Parses `allowed`/`denied` IP or CIDR literals (bare IPs allowed).
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`IP_FILTER_INVALID`) on any unparseable
    /// entry, host bits set, a mapped prefix below /96, more than 256
    /// entries in a list, or when both lists are empty.
    pub fn try_new(allowed: &[&str], denied: &[&str]) -> Result<Self, DomainError> {
        if (allowed.is_empty() && denied.is_empty()) || allowed.len() > 256 || denied.len() > 256 {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "IP_FILTER_INVALID",
                "ip filter requires at least one entry and at most 256 per list",
            ));
        }
        let parse_all = |entries: &[&str]| -> Result<Vec<IpNet>, DomainError> {
            entries.iter().map(|entry| IpNet::parse(entry)).collect()
        };
        Ok(Self {
            allowed: parse_all(allowed)?,
            denied: parse_all(denied)?,
            source: ClientIpSource::Effective,
            unix: UnixSocketAdmission::Deny,
            prefixes: Vec::new(),
        })
    }

    /// Selects which address is judged (see [`ClientIpSource`]).
    #[must_use]
    pub const fn with_source(mut self, source: ClientIpSource) -> Self {
        self.source = source;
        self
    }

    /// Sets Unix-socket admission (see [`UnixSocketAdmission`]).
    #[must_use]
    pub const fn with_unix_socket_admission(mut self, admission: UnixSocketAdmission) -> Self {
        self.unix = admission;
        self
    }

    /// Restricts the filter to paths under `prefixes` (segment-boundary,
    /// over the rewritten path). Empty means every non-probe path.
    /// Entries not starting with `/` are ignored.
    #[must_use]
    pub fn with_prefixes(mut self, prefixes: &[&str]) -> Self {
        self.prefixes = prefixes
            .iter()
            .filter(|prefix| prefix.starts_with('/'))
            .map(|prefix| {
                let trimmed = prefix.trim_end_matches('/');
                if trimmed.is_empty() { String::from("/") } else { String::from(trimmed) }
            })
            .collect();
        self
    }

    fn adjudicate(&self, candidate: IpAddr) -> Result<(), DomainError> {
        let candidate = normalize_candidate(candidate);
        if self.denied.iter().any(|net| net.contains(candidate)) {
            return Err(denied_error());
        }
        if self.allowed.iter().any(|net| net.contains(candidate)) {
            return Ok(());
        }
        if self.allowed.is_empty() {
            return Ok(());
        }
        Err(denied_error())
    }
}

fn denied_error() -> DomainError {
    DomainError::new(ErrorKind::Forbidden, "IP_FILTER_DENIED", "client address is not admitted")
}

fn no_client_error() -> DomainError {
    DomainError::new(
        ErrorKind::Forbidden,
        "IP_FILTER_NO_CLIENT_IP",
        "client address could not be determined",
    )
}

/// Enforces `policy` for one request. Probe paths are always exempt;
/// a prefix mismatch (when prefixes are configured) also passes.
/// Runs after sanitization and rewrites; it never rewrites headers or
/// quota keys (admission only).
pub(crate) fn enforce(
    policy: &IpFilterPolicy,
    path: &str,
    headers: &BTreeMap<String, String>,
    peer: SocketAddr,
    peer_credentials: Option<&PeerCredentials>,
    policies: &RoutePolicies,
) -> Result<(), DomainError> {
    let path_head = path.split_once('?').map_or(path, |(head, _)| head);
    if crate::http_probe::is_probe_path(path_head) {
        return Ok(());
    }
    if !policy.prefixes.is_empty()
        && !policy
            .prefixes
            .iter()
            .any(|prefix| orion_runtime::skip_prefix_matches(prefix, path_head))
    {
        return Ok(());
    }
    let synthetic_unix = peer_credentials.is_some();
    let candidate: Option<IpAddr> = match policy.source {
        ClientIpSource::Peer => {
            if synthetic_unix {
                return match policy.unix {
                    UnixSocketAdmission::Allow => Ok(()),
                    UnixSocketAdmission::Deny => Err(denied_error()),
                };
            }
            Some(peer.ip())
        }
        ClientIpSource::Effective => {
            let cidrs = trusted_cidrs(policies);
            let trusted_peer = peer.port() != 0 && is_trusted_proxy(peer.ip(), &cidrs);
            if synthetic_unix && !trusted_peer {
                return match policy.unix {
                    UnixSocketAdmission::Allow => Ok(()),
                    UnixSocketAdmission::Deny => Err(denied_error()),
                };
            }
            if trusted_peer {
                strict_walk(headers, peer, &cidrs, crate::proxy_trust::proxy_header_name(policies))
            } else {
                Some(peer.ip())
            }
        }
    };
    let candidate = candidate.ok_or_else(no_client_error)?;
    policy.adjudicate(candidate)
}

/// Strict trusted-proxy walk for admission: malformed hops deny instead
/// of falling back to the peer the way observability resolution does.
fn strict_walk(
    headers: &BTreeMap<String, String>,
    peer: SocketAddr,
    cidrs: &orion_security::TrustedCidrs,
    header_name: &str,
) -> Option<IpAddr> {
    let forwarded = headers.get(header_name)?;
    let mut judged: Option<IpAddr> = None;
    for hop in forwarded.rsplit(',').map(str::trim) {
        if hop.is_empty() {
            continue;
        }
        match hop.parse::<IpAddr>() {
            Ok(ip) if is_trusted_proxy(ip, cidrs) => {}
            Ok(ip) => {
                judged = Some(ip);
                break;
            }
            Err(_) => return None,
        }
    }
    Some(judged.unwrap_or_else(|| peer.ip()))
}

/// Shared, immutable IP filter policy handle stored in route policies.
pub type SharedIpFilterPolicy = Arc<IpFilterPolicy>;

#[cfg(test)]
mod tests {
    use super::{ClientIpSource, IpFilterPolicy, UnixSocketAdmission, enforce};
    use crate::http_server::HttpRequest;
    use crate::route_policies::RoutePolicies;
    use orion_contracts::PeerCredentials;
    use std::net::SocketAddr;

    fn request(peer_ip: &str, headers: &[(&str, &str)], path: &str) -> (HttpRequest, SocketAddr) {
        let peer_text = if peer_ip.contains(':') {
            format!("[{peer_ip}]:443")
        } else {
            format!("{peer_ip}:443")
        };
        let peer: SocketAddr = peer_text.parse().expect("peer");
        (
            HttpRequest {
                method: String::from("GET"),
                path: String::from(path),
                headers: headers
                    .iter()
                    .map(|(n, v)| (String::from(*n), String::from(*v)))
                    .collect(),
                body: Vec::new(),
                is_http2: false,
            },
            peer,
        )
    }

    fn policies_with_trusted(trusted: &[String]) -> RoutePolicies {
        RoutePolicies {
            trusted_proxies: trusted.to_vec(),
            trusted_cidrs: crate::proxy_trust::parse_trusted_cidrs(trusted),
            ..RoutePolicies::default()
        }
    }

    #[test]
    fn order_deny_wins_then_allow_then_default() {
        let policy = IpFilterPolicy::try_new(&["10.0.0.0/8"], &["10.0.13.0/24"]).expect("policy");
        let policies = RoutePolicies::default();
        let (req, peer) = request("10.0.13.2", &[], "/admin");
        assert_eq!(enforce(&policy, &req.path, &req.headers, peer, None, &policies).expect_err("denied").code(), "IP_FILTER_DENIED");
        let (req, peer) = request("10.0.14.2", &[], "/admin");
        assert!(enforce(&policy, &req.path, &req.headers, peer, None, &policies).is_ok());
        let (req, peer) = request("203.0.113.9", &[], "/admin");
        assert!(enforce(&policy, &req.path, &req.headers, peer, None, &policies).is_err(), "allowlist default denies");
        let deny_only = IpFilterPolicy::try_new(&[], &["203.0.113.0/24"]).expect("deny only");
        let (req, peer) = request("198.51.100.7", &[], "/admin");
        assert!(enforce(&deny_only, &req.path, &req.headers, peer, None, &policies).is_ok(), "deny-only admits the rest");
    }

    #[test]
    fn spoofed_forwarded_headers_never_widen_admission() {
        let policy = IpFilterPolicy::try_new(&["203.0.113.0/24"], &[]).expect("policy");
        let policies = RoutePolicies::default();
        let (req, peer) = request("198.51.100.7", &[("x-forwarded-for", "203.0.113.9")], "/admin");
        assert!(enforce(&policy, &req.path, &req.headers, peer, None, &policies).is_err(), "untrusted XFF ignored");
        // Trusted proxy with a malformed hop refuses outright.
        let trusted = policies_with_trusted(&[String::from("10.0.0.0/8")]);
        let (req, peer) = request("10.0.0.3", &[("x-forwarded-for", "203.0.113.9, garbage, 10.0.0.2")], "/admin");
        let err = enforce(&policy, &req.path, &req.headers, peer, None, &trusted).expect_err("malformed hop denied");
        assert_eq!(err.code(), "IP_FILTER_NO_CLIENT_IP");
        // Trusted walk judges the first untrusted hop.
        let (req, peer) = request("10.0.0.3", &[("x-forwarded-for", "203.0.113.9, 10.0.0.2")], "/admin");
        assert!(enforce(&policy, &req.path, &req.headers, peer, None, &trusted).is_ok());
    }

    #[test]
    fn parse_rules_and_family_separation() {
        for bad in ["10.0.0.0/33", "192.168.1.10/24", "fe80::1%eth0", "localhost", "::ffff:10.0.0.0/8", " 10.0.0.0/8"] {
            assert!(IpFilterPolicy::try_new(&[bad], &[]).is_err(), "rejected: {bad}");
        }
        assert!(IpFilterPolicy::try_new(&[], &[]).is_err(), "empty policy rejected");
        let bare = IpFilterPolicy::try_new(&["10.0.0.5"], &[]).expect("bare ip");
        let policies = RoutePolicies::default();
        let (req, peer) = request("10.0.0.5", &[], "/x");
        assert!(enforce(&bare, &req.path, &req.headers, peer, None, &policies).is_ok());
        let (req, peer) = request("10.0.0.6", &[], "/x");
        assert!(enforce(&bare, &req.path, &req.headers, peer, None, &policies).is_err());
        let v4_any = IpFilterPolicy::try_new(&["0.0.0.0/0"], &[]).expect("v4 any");
        let (req, peer) = request("2001:db8::1", &[], "/x");
        assert!(enforce(&v4_any, &req.path, &req.headers, peer, None, &policies).is_err(), "v4 any does not admit v6");
        let mapped = IpFilterPolicy::try_new(&["10.0.0.0/8"], &["203.0.113.0/24"]).expect("policy");
        let (req, peer) = request("::ffff:203.0.113.9", &[], "/x");
        assert!(enforce(&mapped, &req.path, &req.headers, peer, None, &policies).is_err(), "mapped candidate judged as v4");
    }

    #[test]
    fn unix_and_peer_sources_and_probe_exemption() {
        let policies = RoutePolicies::default();
        let creds = PeerCredentials { uid: 1000, gid: 1000, pid: None };
        let allow_loopback = IpFilterPolicy::try_new(&["127.0.0.1/32"], &[]).expect("policy");
        let (req, peer) = request("127.0.0.1", &[], "/admin");
        assert!(enforce(&allow_loopback, &req.path, &req.headers, peer, Some(&creds), &policies).is_err(), "UDS synthetic loopback not judged as client");
        let unix_allow = allow_loopback.clone().with_unix_socket_admission(UnixSocketAdmission::Allow);
        assert!(enforce(&unix_allow, &req.path, &req.headers, peer, Some(&creds), &policies).is_ok());
        // Probes always pass, even with a global allowlist that would deny.
        let (req, peer) = request("198.51.100.7", &[], "/livez");
        assert!(enforce(&allow_loopback, &req.path, &req.headers, peer, None, &policies).is_ok(), "probe exempt");
        // Peer source judges the proxy itself behind XFF.
        let peer_sourced = IpFilterPolicy::try_new(&["10.0.0.0/8"], &[])
            .expect("policy")
            .with_source(ClientIpSource::Peer);
        let trusted = policies_with_trusted(&[String::from("10.0.0.0/8")]);
        let (req, peer) = request("10.0.0.3", &[("x-forwarded-for", "203.0.113.9")], "/admin");
        assert!(enforce(&peer_sourced, &req.path, &req.headers, peer, None, &trusted).is_ok(), "peer source judges the proxy");
    }

    #[test]
    fn prefix_scoping_is_segment_bounded() {
        let policy = IpFilterPolicy::try_new(&["203.0.113.0/24"], &[])
            .expect("policy")
            .with_prefixes(&["/admin"]);
        let policies = RoutePolicies::default();
        let (req, peer) = request("198.51.100.7", &[], "/public/page");
        assert!(enforce(&policy, &req.path, &req.headers, peer, None, &policies).is_ok(), "outside scope passes");
        let (req, peer) = request("198.51.100.7", &[], "/administrator");
        assert!(enforce(&policy, &req.path, &req.headers, peer, None, &policies).is_ok(), "sibling prefix not scoped");
        let (req, peer) = request("198.51.100.7", &[], "/admin/panel?tab=1");
        assert!(enforce(&policy, &req.path, &req.headers, peer, None, &policies).is_err(), "scoped path judged, query split");
    }
}
