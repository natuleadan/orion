//! Strict canonical CORS origin and pattern matching (`no_std + alloc`).

use alloc::string::String;

use crate::headers::parse_host_authority;
use crate::policies::CredentialsMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scheme {
    Http,
    Https,
}

impl Scheme {
    fn parse(raw: &str) -> Option<Self> {
        if raw.eq_ignore_ascii_case("https") {
            Some(Self::Https)
        } else if raw.eq_ignore_ascii_case("http") {
            Some(Self::Http)
        } else {
            None
        }
    }

    const fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PatternMode {
    Exact,
    Wildcard,
}

#[derive(Debug)]
struct HostSpec {
    scheme: Scheme,
    host: String,
    port: u16,
    wildcard: bool,
}

fn has_forbidden_chars(raw: &str) -> bool {
    raw.bytes().any(|byte| {
        byte <= 0x20 || byte == 0x7f || matches!(byte, b'/' | b'?' | b'#' | b'@' | b'\\')
    })
}

fn parse_host_part(
    scheme: Scheme,
    host_port: &str,
    mode: PatternMode,
) -> Option<HostSpec> {
    if host_port.is_empty() || has_forbidden_chars(host_port) {
        return None;
    }
    if mode == PatternMode::Wildcard && let Some(suffix) = host_port.strip_prefix("*.") {
        let (host, port) = parse_host_authority(suffix).ok()?;
        let port = port.unwrap_or_else(|| scheme.default_port());
        if port == 0 {
            return None;
        }
        return Some(HostSpec { scheme, host, port, wildcard: true });
    }
    let (host, port) = parse_host_authority(host_port).ok()?;
    let port = port.unwrap_or_else(|| scheme.default_port());
    if port == 0 {
        return None;
    }
    Some(HostSpec { scheme, host, port, wildcard: false })
}

fn parse_spec(raw: &str, mode: PatternMode) -> Option<HostSpec> {
    let trimmed = raw.trim();
    let (scheme_raw, host_port) = trimmed.split_once("://")?;
    let scheme = Scheme::parse(scheme_raw)?;
    parse_host_part(scheme, host_port, mode)
}

/// Returns whether `raw` is a wildcard pattern (`*` or `*.host[...]` after an optional scheme).
pub(crate) fn pattern_is_wildcard(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed == "*" {
        return true;
    }
    let host_port = trimmed.split_once("://").map_or(trimmed, |(_, rest)| rest);
    let host_only = host_port.split_once(':').map_or(host_port, |(host, _)| host);
    host_only == "*" || host_only.starts_with("*.")
}

/// Canonical CORS origin/pattern match.
pub(crate) fn matches(pattern: &str, origin: &str, credentials: CredentialsMode) -> bool {
    let trimmed_pattern = pattern.trim();
    if trimmed_pattern == "*" {
        return matches!(credentials, CredentialsMode::Omit);
    }
    let Some(pattern_spec) = parse_spec(trimmed_pattern, PatternMode::Wildcard) else {
        return false;
    };
    let Some(origin_spec) = parse_spec(origin, PatternMode::Exact) else {
        return false;
    };
    if pattern_spec.scheme != origin_spec.scheme || pattern_spec.port != origin_spec.port {
        return false;
    }
    if pattern_spec.wildcard {
        origin_spec.host.len() > pattern_spec.host.len()
            && origin_spec.host.ends_with(&pattern_spec.host)
            && origin_spec.host.as_bytes().get(origin_spec.host.len() - pattern_spec.host.len() - 1) == Some(&b'.')
    } else {
        pattern_spec.host == origin_spec.host
    }
}

#[cfg(test)]
mod tests {
    use super::{matches, pattern_is_wildcard};
    use crate::policies::CredentialsMode;

    #[test]
    fn exact_match_requires_scheme_host_and_port() {
        assert!(matches("https://app.example", "https://app.example", CredentialsMode::Omit));
        assert!(matches("HTTPS://App.Example:443", "https://app.example", CredentialsMode::Omit));
        assert!(matches("http://app.example", "http://app.example:80", CredentialsMode::Omit));
        assert!(!matches("https://app.example", "http://app.example", CredentialsMode::Omit), "scheme differs");
        assert!(!matches("https://app.example", "https://app.example:8443", CredentialsMode::Omit), "port differs");
        assert!(!matches("https://app.example:8443", "https://app.example", CredentialsMode::Omit), "default port differs");
    }

    #[test]
    fn wildcard_requires_scheme_and_port_and_excludes_apex() {
        assert!(matches("https://*.example.com", "https://api.example.com", CredentialsMode::Omit));
        assert!(!matches("https://*.example.com", "http://api.example.com", CredentialsMode::Omit), "wildcard scheme differs");
        assert!(!matches("https://*.example.com", "https://api.example.com:8443", CredentialsMode::Omit), "wildcard port differs");
        assert!(!matches("https://*.example.com", "https://example.com", CredentialsMode::Omit), "apex excluded");
        assert!(!matches("https://*.example.com", "https://evil.example.com.attacker", CredentialsMode::Omit), "sibling suffix excluded");
        assert!(matches("https://*.example.com:8443", "https://api.example.com:8443", CredentialsMode::Omit));
        assert!(pattern_is_wildcard("*.example.com"));
        assert!(pattern_is_wildcard("*"));
        assert!(!pattern_is_wildcard("https://app.example"));
    }

    #[test]
    fn malformed_origins_never_match() {
        assert!(!matches("https://app.example", "https://app.example/path", CredentialsMode::Omit));
        assert!(!matches("https://app.example", "https://user@app.example", CredentialsMode::Omit));
        assert!(!matches("https://app.example", "https://app.example?x=1", CredentialsMode::Omit));
        assert!(!matches("https://app.example", "ftp://app.example", CredentialsMode::Omit));
        assert!(!matches("https://app.example", "https://[2001:db8::1]", CredentialsMode::Omit));
        assert!(matches("https://[2001:db8::1]", "https://[2001:db8::1]", CredentialsMode::Omit));
        assert!(matches("*", "https://any.example", CredentialsMode::Omit));
        assert!(!matches("*", "https://any.example", CredentialsMode::Include));
    }
}
