//! Bounded outbound cookie store for the pinned HTTP client.
//!
//! Deliberate limitations, seated in the design: there is no public
//! suffix list (no new core dependency), so a `Domain` attribute
//! must be an IP literal, `localhost`, or contain a dot and must
//! name the issuing host or a parent suffix of it; `Expires`
//! attributes are ignored (only `Max-Age` bounds lifetime); path
//! matching follows RFC 6265. Clocks are always injected by the
//! caller (`now_ms`) so behaviour is deterministic in tests.

use std::sync::Mutex;

/// Maximum distinct cookie domains retained. Sized for a bounded
/// store: with [`MAX_COOKIES_PER_HOST`] the worst case holds
/// 256 x 32 entries (low thousands of records, a few MiB at most).
pub const MAX_COOKIE_HOSTS: usize = 256;
/// Maximum cookies retained per domain (see [`MAX_COOKIE_HOSTS`]).
pub const MAX_COOKIES_PER_HOST: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
struct CookieRecord {
    name: String,
    value: String,
    domain: String,
    host_only: bool,
    path: String,
    secure: bool,
    expires_at_ms: Option<u64>,
}

/// Thread-safe bounded cookie jar shared by client clones.
#[derive(Debug, Default)]
pub struct OutboundCookieStore {
    records: Mutex<Vec<CookieRecord>>, max_hosts: usize, max_per_host: usize,
}

impl OutboundCookieStore {
    /// Creates an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self { records: Mutex::new(Vec::new()), max_hosts: MAX_COOKIE_HOSTS, max_per_host: MAX_COOKIES_PER_HOST }
    }

    /// Creates a store with caller-chosen host/cookie caps (minimum 1 each).
    #[must_use]
    pub fn new_with_limits(max_hosts: usize, max_per_host: usize) -> Self { Self { records: Mutex::new(Vec::new()), max_hosts: max_hosts.max(1), max_per_host: max_per_host.max(1) } }

    /// Stores every `Set-Cookie` value received from `host` at
    /// `request_path`, expiring entries at `now_ms + Max-Age`. A
    /// `Domain` attribute naming neither the issuing host nor a
    /// parent suffix of it is ignored (no cookie planting).
    pub fn store_from_headers(&self, host: &str, request_path: &str, scheme: &str, set_cookie_values: &[String], now_ms: u64) {
        let Ok(mut records) = self.records.lock() else { return };
        records.retain(|record| record.expires_at_ms.is_none_or(|expiry| expiry > now_ms));
        let over_https = scheme.eq_ignore_ascii_case("https");
        for raw in set_cookie_values {
            let Some(record) = parse_set_cookie(raw, host, request_path, now_ms) else { continue };
            if record.secure && !over_https {
                continue;
            }
            records.retain(|existing| !(existing.name == record.name && existing.domain == record.domain && existing.path == record.path));
            records.push(record);
        }
        evict(&mut records, if self.max_hosts == 0 { MAX_COOKIE_HOSTS } else { self.max_hosts }, if self.max_per_host == 0 { MAX_COOKIES_PER_HOST } else { self.max_per_host });
    }

    /// Returns the `Cookie` header value for a request to `host`
    /// at `path`, or `None` when no stored cookie applies.
    #[must_use]
    pub fn cookie_header_for(&self, host: &str, path: &str, scheme: &str, now_ms: u64) -> Option<String> {
        let https = scheme.eq_ignore_ascii_case("https");
        let Ok(mut records) = self.records.lock() else { return None };
        records.retain(|record| record.expires_at_ms.is_none_or(|expiry| expiry > now_ms));
        let host = host.to_ascii_lowercase();
        let mut pairs: Vec<String> = Vec::new();
        for record in records.iter() {
            if record.secure && !https {
                continue;
            }
            if !path_matches(&record.path, path) {
                continue;
            }
            let domain_matches = if record.host_only {
                host == record.domain
            } else {
                host == record.domain || host.ends_with(&format!(".{}", record.domain))
            };
            if domain_matches {
                pairs.push(format!("{}={}", record.name, record.value));
            }
        }
        (!pairs.is_empty()).then(|| pairs.join("; "))
    }

    /// Returns the number of stored cookies (for tests/diagnostics).
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.lock().map_or(0, |records| records.len())
    }

    /// Returns `true` when no cookies are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn evict(records: &mut Vec<CookieRecord>, max_hosts: usize, max_per_host: usize) {
    // Per-host cap first: drop the oldest entries of over-full hosts.
    let mut hosts: Vec<String> = Vec::new();
    for record in records.iter() {
        if !hosts.contains(&record.domain) {
            hosts.push(record.domain.clone());
        }
    }
    for host in &hosts {
        let mut count = records.iter().filter(|record| &record.domain == host).count();
        let mut index = 0;
        while count > max_per_host && index < records.len() {
            if &records[index].domain == host {
                records.remove(index);
                count -= 1;
            } else {
                index += 1;
            }
        }
    }
    // Global host cap: drop records of the oldest remaining hosts.
    let mut remaining_hosts: Vec<String> = Vec::new();
    for record in records.iter() {
        if !remaining_hosts.contains(&record.domain) {
            remaining_hosts.push(record.domain.clone());
        }
    }
    while remaining_hosts.len() > max_hosts {
        let oldest = remaining_hosts.remove(0);
        records.retain(|record| record.domain != oldest);
    }
}

fn parse_set_cookie(raw: &str, request_host: &str, request_path: &str, now_ms: u64) -> Option<CookieRecord> {
    let mut segments = raw.split(';');
    let pair = segments.next()?.trim();
    let (name, value) = pair.split_once('=')?;
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    let host = request_host.to_ascii_lowercase();
    let mut domain = host.clone();
    let mut host_only = true;
    let mut path = default_path(request_path);
    let mut secure = false;
    let mut max_age_ms: Option<u64> = None;
    for segment in segments {
        let segment = segment.trim();
        let (attr_name, attr_value) = match segment.split_once('=') {
            Some((key, value)) => (key.trim(), Some(value.trim())),
            None => (segment, None),
        };
        if attr_name.eq_ignore_ascii_case("domain") {
            let candidate = attr_value.unwrap_or("").trim_start_matches('.').to_ascii_lowercase();
            if candidate.is_empty() || !domain_acceptable(&candidate) || !(candidate == host || host.ends_with(&format!(".{candidate}"))) {
                return None;
            }
            domain = candidate;
            host_only = false;
        } else if attr_name.eq_ignore_ascii_case("path") {
            if let Some(value) = attr_value
                && value.starts_with('/')
            {
                path = String::from(value);
            }
        } else if attr_name.eq_ignore_ascii_case("max-age") {
            if let Some(value) = attr_value
                && let Ok(seconds) = value.parse::<i64>()
            {
                max_age_ms = Some(if seconds <= 0 { 0 } else { u64::try_from(seconds).unwrap_or(u64::MAX).saturating_mul(1_000) });
            }
        } else if attr_name.eq_ignore_ascii_case("secure") {
            secure = true;
        }
    }
    Some(CookieRecord {
        name: String::from(name),
        value: String::from(value.trim()),
        domain,
        host_only,
        path,
        secure,
        expires_at_ms: max_age_ms.map(|delta| now_ms.saturating_add(delta)),
    })
}

fn domain_acceptable(domain: &str) -> bool {
    domain == "localhost"
        || domain.contains('.')
        || domain.parse::<std::net::IpAddr>().is_ok()
}

fn default_path(request_path: &str) -> String {
    match request_path.rfind('/') {
        Some(0) | None => String::from("/"),
        Some(index) => String::from(&request_path[..index]),
    }
}

/// RFC 6265 path matching: equal, cookie-path is a prefix ending
/// in `/`, or the next request-path character after the prefix
/// is `/`.
fn path_matches(cookie_path: &str, request_path: &str) -> bool {
    if request_path == cookie_path {
        return true;
    }
    request_path.starts_with(cookie_path)
        && (cookie_path.ends_with('/') || request_path.as_bytes().get(cookie_path.len()) == Some(&b'/'))
}


/// Options for programmatic cookie storage via [`OutboundCookieStore::set`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CookieSetOptions {
    /// Explicit cookie domain (must be the host or a parent suffix of it).
    pub domain: Option<String>,
    /// Cookie path (defaults to the request directory).
    pub path: Option<String>,
    /// Only send over HTTPS.
    pub secure: bool,
    /// Lifetime in seconds (`None` = session cookie).
    pub max_age_secs: Option<u64>,
}

impl OutboundCookieStore {
    /// Stores a cookie programmatically, applying the same domain
    /// rules as received `Set-Cookie` values. Returns `false` when
    /// the domain is not the host or a parent suffix of it.
    pub fn set(&self, host: &str, request_path: &str, name: &str, value: &str, options: &CookieSetOptions, now_ms: u64) -> bool {
        if name.is_empty()
            || name.bytes().any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'(' | b')' | b'<' | b'>' | b'@' | b',' | b';' | b':' | b'\\' | b'"' | b'/' | b'[' | b']' | b'?' | b'=' | b'{' | b'}'))
            || value.bytes().any(|b| b < 0x20 || b == 0x7f || b == b';')
        {
            return false;
        }
        let host = host.to_ascii_lowercase();
        let (domain, host_only) = match &options.domain {
            Some(candidate) => {
                let candidate = candidate.trim_start_matches('.').to_ascii_lowercase();
                if !domain_acceptable(&candidate) || !(candidate == host || host.ends_with(&format!(".{candidate}"))) {
                    return false;
                }
                (candidate, false)
            }
            None => (host, true),
        };
        let path = options.path.clone().filter(|path| path.starts_with('/')).unwrap_or_else(|| default_path(request_path));
        let expires_at_ms = options.max_age_secs.map(|secs| now_ms.saturating_add(secs.saturating_mul(1_000)));
        let Ok(mut records) = self.records.lock() else { return false };
        records.retain(|record| record.name != name || record.domain != domain || record.path != path);
        records.push(CookieRecord {
            name: String::from(name),
            value: String::from(value),
            domain,
            host_only,
            path,
            secure: options.secure,
            expires_at_ms,
        });
        evict(&mut records, if self.max_hosts == 0 { MAX_COOKIE_HOSTS } else { self.max_hosts }, if self.max_per_host == 0 { MAX_COOKIES_PER_HOST } else { self.max_per_host });
        true
    }
}

#[cfg(test)]
mod tests {
    use super::OutboundCookieStore;

    #[test]
    fn host_only_cookie_matches_only_the_issuing_host() {
        let store = OutboundCookieStore::new();
        store.store_from_headers("api.example.com", "/v1/login", "http", &["sid=abc; Path=/".to_string()], 1_000);
        assert_eq!(store.cookie_header_for("api.example.com", "/v1/me", "http", 2_000).as_deref(), Some("sid=abc"));
        assert_eq!(store.cookie_header_for("other.example.com", "/v1/me", "http", 2_000), None);
        assert_eq!(store.cookie_header_for("sub.api.example.com", "/v1/me", "http", 2_000), None);
    }

    #[test]
    fn domain_cookie_matches_subdomains_but_rejects_bare_tld() {
        let store = OutboundCookieStore::new();
        store.store_from_headers("example.com", "/", "http", &["wide=1; Domain=.example.com".to_string()], 1_000);
        assert_eq!(store.cookie_header_for("a.example.com", "/", "http", 2_000).as_deref(), Some("wide=1"));
        let rejected = OutboundCookieStore::new();
        rejected.store_from_headers("example.com", "/", "http", &["tld=1; Domain=com".to_string()], 1_000);
        assert!(rejected.is_empty(), "suffix without a dot is not stored");
    }

    #[test]
    fn secure_and_expired_cookies_are_withheld() {
        let store = OutboundCookieStore::new();
        store.store_from_headers("example.com", "/", "https", &["sec=1; Secure".to_string()], 1_000);
        store.store_from_headers("example.com", "/", "http", &["old=1; Max-Age=10".to_string()], 1_000);
        assert_eq!(store.cookie_header_for("example.com", "/", "http", 2_000).as_deref(), Some("old=1"));
        assert_eq!(
            store.cookie_header_for("example.com", "/", "https", 20_000).as_deref(),
            Some("sec=1"),
            "expired cookie withheld, secure cookie sent over https"
        );
    }
}
