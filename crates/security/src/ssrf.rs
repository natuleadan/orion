//! Outbound SSRF policy blocking loopback, link-local, private, and IPv4-mapped IPv6 targets.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::error::SecurityError;
use crate::headers::{contains_bidi_control, has_crlf_or_nul};

/// Outbound URL and IP validation policy against SSRF and DNS rebinding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SsrfPolicy {
 /// Allow `http://` in addition to `https://`.
    pub allow_plain_http: bool,
 /// Allow RFC 1918/CGNAT/ULA addresses (must be `false` in production).
    pub allow_private_ips: bool,
 /// Explicit opt-in for loopback addresses used by local test doubles and daemons.
    pub allow_loopback: bool,
}

impl SsrfPolicy {
 /// Validates an outbound URL string before DNS resolution.
 ///
 /// # Errors
 ///
 /// Returns [`SecurityError`] on CRLF, Bidi, disallowed scheme, obfuscated IP literals,
 /// or private/reserved IP literals.
    pub fn validate_url(&self, raw_url: &str) -> Result<(), SecurityError> {
        if has_crlf_or_nul(raw_url) {
            return Err(SecurityError::CrlfInjection);
        }
        if contains_bidi_control(raw_url) {
            return Err(SecurityError::BidiForbidden);
        }

        let (scheme, rest) = raw_url.split_once("://").ok_or(SecurityError::InvalidUrl)?;
        let scheme_ok = match scheme.to_ascii_lowercase().as_str() {
            "https" => true,
            "http" => self.allow_plain_http,
            _ => false,
        };
        if !scheme_ok {
            return Err(SecurityError::SsrfBlocked);
        }

        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return Err(SecurityError::InvalidUrl);
        }
        let host = extract_host(authority);
        if host.is_empty() {
            return Err(SecurityError::InvalidUrl);
        }

        let lower_host = crate::url_norm::normalize_host_ascii(host).map_err(|err| {
            if err == SecurityError::BidiForbidden {
                err
            } else {
                SecurityError::SsrfBlocked
            }
        })?;
        let trimmed_host = lower_host.as_str();
        if trimmed_host.is_empty() || trimmed_host.ends_with('.') {
            return Err(SecurityError::SsrfBlocked);
        }
        if !self.allow_loopback
            && (trimmed_host == "localhost"
                || trimmed_host.ends_with(".localhost")
                || trimmed_host.rsplit('.').next() == Some("local")
                || trimmed_host.ends_with(".internal"))
        {
            return Err(SecurityError::SsrfBlocked);
        }

        if let Ok(ip) = trimmed_host.parse::<IpAddr>() {
            return self.validate_ip(ip);
        }

 // Reject octal, hex, short-form, or single-integer IPv4 obfuscation (e.g. 0177.0.0.1, 0x7f.0.0.1, 127.1, 2130706433).
        if is_obfuscated_ipv4_literal(trimmed_host) {
            return Err(SecurityError::SsrfBlocked);
        }

        Ok(())
    }

 /// Validates an already-resolved IP address (blocks DNS-rebinding into private ranges).
 ///
 /// # Errors
 ///
 /// Returns [`SecurityError::SsrfBlocked`] if the IP is non-global.
 /// `allow_private_ips` opens RFC 1918/CGNAT/ULA for internal VLANs but never
 /// opens link-local/IMDS (`169.254.0.0/16`), unspecified, loopback, or multicast.
    pub fn validate_ip(&self, ip: IpAddr) -> Result<(), SecurityError> {
        if is_always_blocked_ip(ip, *self) {
            return Err(SecurityError::SsrfBlocked);
        }
        if self.allow_private_ips {
            return Ok(());
        }
        match ip {
            IpAddr::V4(v4) => {
                if is_forbidden_v4(v4) {
                    Err(SecurityError::SsrfBlocked)
                } else {
                    Ok(())
                }
            }
            IpAddr::V6(v6) => {
                if is_forbidden_v6(v6) {
                    Err(SecurityError::SsrfBlocked)
                } else {
                    Ok(())
                }
            }
        }
    }
}

fn extract_host(authority: &str) -> &str {
    if authority.starts_with('[') {
        if let Some(end) = authority.find(']') {
            return &authority[1..end];
        }
        return "";
    }
    authority.split(':').next().unwrap_or("")
}

fn is_always_blocked_ip(ip: IpAddr, policy: SsrfPolicy) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o == [0, 0, 0, 0]
                || (o[0] == 169 && o[1] == 254)
                || (v4.is_loopback() && !policy.allow_loopback)
                || v4.is_multicast()
        }
        IpAddr::V6(v6) => {
 // Check native V6 special addresses before any V4 projection: `to_ipv4`
 // maps `:1` to `0.0.0.1`, which would otherwise slip through.
            if v6.is_unspecified()
                || (v6.is_loopback() && !policy.allow_loopback)
                || v6.is_multicast()
            {
                return true;
            }
            if let Some(v4) = v6.to_ipv4_mapped().or_else(|| v6.to_ipv4()) {
                return is_always_blocked_ip(IpAddr::V4(v4), policy);
            }
            let segs = v6.segments();
 // 6to4 (2002:/16) embeds V4 in segments 1-2. NAT64 embeds it in the
 // trailing segments for well-known 64:ff9b:/96 and in the RFC 6052
 // positions for local-use 64:ff9b:1:/48; inspect all of them.
            let mut candidates = [(0_u16, 0_u16); 4];
            let mut count = 0_usize;
            if segs[0] == 0x2002 {
                candidates[count] = (segs[1], segs[2]);
                count += 1;
            }
            if segs[0] == 0x0064 && segs[1] == 0xff9b {
                candidates[count] = (segs[6], segs[7]);
                count += 1;
                candidates[count] = (segs[4], segs[5]);
                count += 1;
                candidates[count] = (segs[2], segs[3]);
                count += 1;
            }
            candidates[..count].iter().any(|&(high, low)| {
                let v4 = Ipv4Addr::new(
                    u8::try_from((high >> 8) & 0xff).unwrap_or(0),
                    u8::try_from(high & 0xff).unwrap_or(0),
                    u8::try_from((low >> 8) & 0xff).unwrap_or(0),
                    u8::try_from(low & 0xff).unwrap_or(0),
                );
                is_always_blocked_ip(IpAddr::V4(v4), policy)
            })
        }
    }
}

fn is_forbidden_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
 // 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10 (CGNAT), 127.0.0.0/8,
 // 169.254.0.0/16 (link-local/IMDS), 172.16.0.0/12, 192.168.0.0/16,
 // 192.0.0.0/24 (IETF), 192.0.2.0/24/198.51.100.0/24/203.0.113.0/24 (docs),
 // 198.18.0.0/15 (benchmarking), 224.0.0.0/4 (multicast/reserved)
    o[0] == 0
        || o[0] == 10
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        || o[0] == 127
        || (o[0] == 169 && o[1] == 254)
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2))
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        || o[0] >= 224
}

fn is_forbidden_v6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return true;
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_v4(v4);
    }
    if let Some(v4) = ip.to_ipv4() {
        return is_forbidden_v4(v4);
    }
    let segs = ip.segments();
 // fc00:/7 (ULA including fd00:/8), fe80:/10 (link-local), fec0:/10 (deprecated site-local),
 // 64:ff9b:/96 (NAT64 well-known + local-use 64:ff9b:1:/48), 100:/64 (discard),
 // 2001:db8:/32 (docs), 2002:/16 (6to4), 2001:/32 (Teredo)
    (segs[0] & 0xfe00) == 0xfc00
        || (segs[0] & 0xffc0) == 0xfe80
        || (segs[0] & 0xffc0) == 0xfec0
        || (segs[0] == 0x0064 && segs[1] == 0xff9b)
        || (segs[0] == 0x0100 && segs[1] == 0x0000 && segs[2] == 0x0000 && segs[3] == 0x0000)
        || (segs[0] == 0x2001 && segs[1] == 0x0db8)
        || segs[0] == 0x2002
        || (segs[0] == 0x2001 && segs[1] == 0x0000)
}

fn is_ipv4_numeric_part(part: &str) -> bool {
    if part.is_empty() {
        return false;
    }
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    part.bytes().all(|b| b.is_ascii_digit())
}

fn is_obfuscated_ipv4_literal(host: &str) -> bool {
    let mut count = 0_usize;
    for part in host.split('.') {
        if count >= 4 || !is_ipv4_numeric_part(part) {
            return false;
        }
        count += 1;
    }
    (1..=4).contains(&count)
}

/// Fuzz-target entry helper for `fuzz_ssrf_url`.
pub fn fuzz_parse_ssrf(data: &[u8]) {
    if let Ok(s) = core::str::from_utf8(data) {
        let policy = SsrfPolicy::default();
        let _ = policy.validate_url(s);
        let hosts = crate::headers::AllowedHosts::new(["api.example.com", "*.internal.test"]);
        let _ = hosts.validate(s);
    }
}
