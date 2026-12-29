//! Bounded RFC 6265 / RFC 6265bis outbound cookie store for the pinned HTTP client.
//!
//! Deliberate boundary: there is no embedded public suffix list (no new core
//! dependency), so a `Domain` attribute must be an IP literal, `localhost`, or
//! contain a dot and must name the issuing host or a parent suffix of it.
//! Supports `Max-Age` (takes precedence) and `Expires` (RFC 6265 §5.1.1),
//! `__Secure-` / `__Host-` cookie prefixes, 4096-byte cookie size caps,
//! protection against `http://` overwriting or evicting `Secure` cookies,
//! `inserted_order` preservation across updates, and RFC 6265 §5.4 sorting.

#[path = "outbound_cookies_date.rs"]
mod date;
#[path = "outbound_cookies_ops.rs"]
mod ops;

use std::cmp::Reverse;
use std::sync::Mutex;

/// Maximum distinct cookie domains retained.
pub const MAX_COOKIE_HOSTS: usize = 256;
/// Maximum cookies retained per domain (see [`MAX_COOKIE_HOSTS`]).
pub const MAX_COOKIES_PER_HOST: usize = 32;
/// Maximum combined `name.len() + value.len()` per cookie (RFC 6265bis).
pub const MAX_COOKIE_BYTES: usize = 4_096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CookieRecord {
    pub(super) name: String,
    pub(super) value: String,
    pub(super) domain: String,
    pub(super) host_only: bool,
    pub(super) path: String,
    pub(super) secure: bool,
    pub(super) expires_at_ms: Option<u64>,
    pub(super) inserted_order: u64,
}

#[derive(Debug, Default)]
struct CookieJarState {
    records: Vec<CookieRecord>,
    next_seq: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WriteOrigin {
    SecureScheme,
    InsecureScheme,
}

/// Thread-safe bounded cookie jar shared by client clones.
#[derive(Debug, Default)]
pub struct OutboundCookieStore {
    state: Mutex<CookieJarState>,
    max_hosts: usize,
    max_per_host: usize,
}

impl OutboundCookieStore {
    /// Creates an empty store with default caps.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Mutex::new(CookieJarState::default()),
            max_hosts: MAX_COOKIE_HOSTS,
            max_per_host: MAX_COOKIES_PER_HOST,
        }
    }

    /// Creates a store with caller-chosen host/cookie caps (minimum 1 each).
    #[must_use]
    pub fn new_with_limits(max_hosts: usize, max_per_host: usize) -> Self {
        Self {
            state: Mutex::new(CookieJarState::default()),
            max_hosts: max_hosts.max(1),
            max_per_host: max_per_host.max(1),
        }
    }

    /// Records all accepted `Set-Cookie` headers returned by `host` for `request_path`.
    pub fn store_from_headers(
        &self,
        host: &str,
        request_path: &str,
        scheme: &str,
        set_cookie_values: &[String],
        now_ms: u64,
    ) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        ops::purge_expired(&mut state.records, now_ms);
        let origin = if scheme.eq_ignore_ascii_case("https") {
            WriteOrigin::SecureScheme
        } else {
            WriteOrigin::InsecureScheme
        };
        let max_hosts = self.effective_max_hosts();
        let max_per_host = self.effective_max_per_host();
        for raw in set_cookie_values {
            let Some(mut record) = ops::parse_set_cookie(raw, host, request_path, now_ms) else {
                continue;
            };
            if !ops::prefix_rules_satisfied(&record, origin) {
                continue;
            }
            if record.secure && origin == WriteOrigin::InsecureScheme {
                continue;
            }
            if origin == WriteOrigin::InsecureScheme
                && ops::shadows_secure(&state.records, &record)
            {
                continue;
            }
            let is_expired = record.expires_at_ms.is_some_and(|exp| exp <= now_ms);
            let existing_pos = state.records.iter().position(|existing| {
                existing.name == record.name
                    && existing.domain == record.domain
                    && existing.path == record.path
            });
            if is_expired {
                if let Some(pos) = existing_pos
                    && (origin == WriteOrigin::SecureScheme || !state.records[pos].secure)
                {
                    let _ = state.records.remove(pos);
                }
                continue;
            }
            if let Some(pos) = existing_pos {
                if origin == WriteOrigin::InsecureScheme && state.records[pos].secure {
                    continue;
                }
                record.inserted_order = state.records[pos].inserted_order;
                state.records[pos] = record;
            } else {
                state.next_seq = state.next_seq.saturating_add(1);
                record.inserted_order = state.next_seq;
                state.records.push(record);
                ops::evict(&mut state.records, max_hosts, max_per_host, now_ms, origin);
            }
        }
    }

    /// Returns the `Cookie` header value for a request to `host` at `path`,
    /// sorted by longest path first and oldest creation sequence second.
    #[must_use]
    pub fn cookie_header_for(
        &self,
        host: &str,
        path: &str,
        scheme: &str,
        now_ms: u64,
    ) -> Option<String> {
        let https = scheme.eq_ignore_ascii_case("https");
        let Ok(mut state) = self.state.lock() else {
            return None;
        };
        ops::purge_expired(&mut state.records, now_ms);
        let host = host.to_ascii_lowercase();
        let mut matched: Vec<&CookieRecord> = state
            .records
            .iter()
            .filter(|record| {
                (!record.secure || https)
                    && ops::path_matches(&record.path, path)
                    && ops::domain_matches_host(record, &host)
            })
            .collect();
        if matched.is_empty() {
            return None;
        }
        matched.sort_by_key(|record| (Reverse(record.path.len()), record.inserted_order));
        let pairs: Vec<String> = matched
            .into_iter()
            .map(|record| format!("{}={}", record.name, record.value))
            .collect();
        Some(pairs.join("; "))
    }

    /// Returns the number of stored cookies (for tests/diagnostics).
    #[must_use]
    pub fn len(&self) -> usize {
        self.state.lock().map_or(0, |state| state.records.len())
    }

    /// Returns `true` when no cookies are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    const fn effective_max_hosts(&self) -> usize {
        if self.max_hosts == 0 {
            MAX_COOKIE_HOSTS
        } else {
            self.max_hosts
        }
    }

    const fn effective_max_per_host(&self) -> usize {
        if self.max_per_host == 0 {
            MAX_COOKIES_PER_HOST
        } else {
            self.max_per_host
        }
    }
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
    /// Stores a cookie programmatically, applying the same domain and prefix
    /// rules as received `Set-Cookie` values.
    pub fn set(
        &self,
        host: &str,
        request_path: &str,
        name: &str,
        value: &str,
        options: &CookieSetOptions,
        now_ms: u64,
    ) -> bool {
        if !ops::valid_cookie_name_value(name, value) {
            return false;
        }
        let host = host.to_ascii_lowercase();
        let (domain, host_only) = match &options.domain {
            Some(candidate) => {
                let candidate = candidate.trim_start_matches('.').to_ascii_lowercase();
                if !ops::domain_acceptable(&candidate)
                    || !(candidate == host || host.ends_with(&format!(".{candidate}")))
                {
                    return false;
                }
                (candidate, false)
            }
            None => (host, true),
        };
        let path = options
            .path
            .clone()
            .filter(|p| p.starts_with('/'))
            .unwrap_or_else(|| ops::default_path(request_path));
        let expires_at_ms = options
            .max_age_secs
            .map(|secs| now_ms.saturating_add(secs.saturating_mul(1_000)));
        let mut record = CookieRecord {
            name: String::from(name),
            value: String::from(value),
            domain,
            host_only,
            path,
            secure: options.secure,
            expires_at_ms,
            inserted_order: 0,
        };
        let origin = if options.secure {
            WriteOrigin::SecureScheme
        } else {
            WriteOrigin::InsecureScheme
        };
        if !ops::prefix_rules_satisfied(&record, origin) {
            return false;
        }
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        if origin == WriteOrigin::InsecureScheme && ops::shadows_secure(&state.records, &record) {
            return false;
        }
        if let Some(pos) = state.records.iter().position(|r| {
            r.name == record.name && r.domain == record.domain && r.path == record.path
        }) {
            if origin == WriteOrigin::InsecureScheme && state.records[pos].secure {
                return false;
            }
            record.inserted_order = state.records[pos].inserted_order;
            state.records[pos] = record;
        } else {
            state.next_seq = state.next_seq.saturating_add(1);
            record.inserted_order = state.next_seq;
            state.records.push(record);
            ops::evict(
                &mut state.records,
                self.effective_max_hosts(),
                self.effective_max_per_host(),
                now_ms,
                origin,
            );
        }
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
    fn expires_prefix_rules_sorting_and_secure_protection() {
        let store = OutboundCookieStore::new_with_limits(4, 2);
        store.store_from_headers("example.com", "/", "http", &["__Secure-tok=1; Secure".to_string()], 1_000);
        store.store_from_headers("example.com", "/", "https", &["__Host-sid=1; Secure; Domain=example.com; Path=/".to_string()], 1_000);
        assert!(store.is_empty());

        store.store_from_headers("example.com", "/", "https", &["__Host-ok=1; Secure; Path=/".to_string()], 1_000);
        store.store_from_headers("example.com", "/", "http", &["__Host-ok=evil; Path=/".to_string()], 1_500);
        assert_eq!(store.cookie_header_for("example.com", "/", "https", 2_000).as_deref(), Some("__Host-ok=1"));

        store.store_from_headers("example.com", "/app", "https", &["exp=1; Expires=Thu, 01 Jan 2026 00:00:00 GMT; Path=/app".to_string()], 1_000);
        assert_eq!(
            store.cookie_header_for("example.com", "/app/x", "https", 2_000).as_deref(),
            Some("exp=1; __Host-ok=1"),
            "longer path sorts first"
        );
        store.store_from_headers("example.com", "/app", "https", &["exp=gone; Max-Age=0; Path=/app".to_string()], 2_000);
        assert_eq!(store.len(), 1);
    }
}
