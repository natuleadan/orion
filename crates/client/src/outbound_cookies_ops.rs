//! Parsing, validation, and bounded eviction helpers for [`super::OutboundCookieStore`].

use super::date;
use super::{CookieRecord, MAX_COOKIE_BYTES, WriteOrigin};

pub(super) fn purge_expired(records: &mut Vec<CookieRecord>, now_ms: u64) {
    records.retain(|record| record.expires_at_ms.is_none_or(|expiry| expiry > now_ms));
}

pub(super) fn domain_matches_host(record: &CookieRecord, host_lower: &str) -> bool {
    if record.host_only {
        host_lower == record.domain
    } else {
        host_lower == record.domain || host_lower.ends_with(&format!(".{}", record.domain))
    }
}

pub(super) fn prefix_rules_satisfied(record: &CookieRecord, origin: WriteOrigin) -> bool {
    if record.name.starts_with("__Secure-") {
        return origin == WriteOrigin::SecureScheme && record.secure;
    }
    if record.name.starts_with("__Host-") {
        return origin == WriteOrigin::SecureScheme
            && record.secure
            && record.host_only
            && record.path == "/";
    }
    true
}

fn domains_overlap(a: &CookieRecord, b: &CookieRecord) -> bool {
    a.domain == b.domain
        || (!a.host_only && b.domain.ends_with(&format!(".{}", a.domain)))
        || (!b.host_only && a.domain.ends_with(&format!(".{}", b.domain)))
}

pub(super) fn shadows_secure(records: &[CookieRecord], candidate: &CookieRecord) -> bool {
    records.iter().any(|existing| {
        existing.secure
            && existing.name == candidate.name
            && domains_overlap(existing, candidate)
            && (path_matches(&existing.path, &candidate.path)
                || path_matches(&candidate.path, &existing.path))
    })
}

pub(super) fn evict(
    records: &mut Vec<CookieRecord>,
    max_hosts: usize,
    max_per_host: usize,
    now_ms: u64,
    origin: WriteOrigin,
) {
    purge_expired(records, now_ms);
    let mut hosts: Vec<String> = Vec::new();
    for record in records.iter() {
        if !hosts.contains(&record.domain) {
            hosts.push(record.domain.clone());
        }
    }
    for host in &hosts {
        while records.iter().filter(|r| &r.domain == host).count() > max_per_host {
            if let Some(idx) = find_victim(records, Some(host.as_str()), origin) {
                let _ = records.remove(idx);
            } else {
                // Only Secure cookies remain under an insecure write: drop the newest insecure record.
                let _ = records.pop();
                break;
            }
        }
    }
    loop {
        let mut distinct: Vec<String> = Vec::new();
        for record in records.iter() {
            if !distinct.contains(&record.domain) {
                distinct.push(record.domain.clone());
            }
        }
        if distinct.len() <= max_hosts {
            break;
        }
        let victim_host = distinct
            .iter()
            .find(|h| {
                origin == WriteOrigin::SecureScheme
                    || !records.iter().any(|r| &r.domain == *h && r.secure)
            })
            .cloned();
        if let Some(host) = victim_host {
            records.retain(|r| r.domain != host);
        } else {
            let _ = records.pop();
            break;
        }
    }
}

fn find_victim(
    records: &[CookieRecord],
    domain: Option<&str>,
    origin: WriteOrigin,
) -> Option<usize> {
    let non_secure = records
        .iter()
        .enumerate()
        .filter(|(_, r)| domain.is_none_or(|d| r.domain == d) && !r.secure)
        .min_by_key(|(_, r)| r.inserted_order)
        .map(|(idx, _)| idx);
    if non_secure.is_some() {
        return non_secure;
    }
    if origin == WriteOrigin::InsecureScheme {
        return None;
    }
    records
        .iter()
        .enumerate()
        .filter(|(_, r)| domain.is_none_or(|d| r.domain == d))
        .min_by_key(|(_, r)| r.inserted_order)
        .map(|(idx, _)| idx)
}

pub(super) fn valid_cookie_name_value(name: &str, value: &str) -> bool {
    !name.is_empty()
        && name.len().saturating_add(value.len()) <= MAX_COOKIE_BYTES
        && !name.bytes().any(|b| {
            b <= 0x20
                || b == 0x7f
                || matches!(
                    b,
                    b'(' | b')'
                        | b'<'
                        | b'>'
                        | b'@'
                        | b','
                        | b';'
                        | b':'
                        | b'\\'
                        | b'"'
                        | b'/'
                        | b'['
                        | b']'
                        | b'?'
                        | b'='
                        | b'{'
                        | b'}'
                )
        })
        && !value.bytes().any(|b| b < 0x20 || b == 0x7f || b == b';')
}

pub(super) fn parse_set_cookie(
    raw: &str,
    request_host: &str,
    request_path: &str,
    now_ms: u64,
) -> Option<CookieRecord> {
    let mut segments = raw.split(';');
    let pair = segments.next()?.trim();
    let (name, value) = pair.split_once('=')?;
    let name = name.trim();
    let value = value.trim();
    if !valid_cookie_name_value(name, value) {
        return None;
    }
    let host = request_host.to_ascii_lowercase();
    let mut domain = host.clone();
    let mut host_only = true;
    let mut path = default_path(request_path);
    let mut secure = false;
    let mut max_age_expires: Option<u64> = None;
    let mut expires_attr: Option<u64> = None;

    for segment in segments {
        let segment = segment.trim();
        let (attr_name, attr_value) = match segment.split_once('=') {
            Some((key, val)) => (key.trim(), Some(val.trim())),
            None => (segment, None),
        };
        if attr_name.eq_ignore_ascii_case("domain") {
            let candidate = attr_value
                .unwrap_or("")
                .trim_start_matches('.')
                .to_ascii_lowercase();
            if candidate.is_empty()
                || !domain_acceptable(&candidate)
                || !(candidate == host || host.ends_with(&format!(".{candidate}")))
            {
                return None;
            }
            domain = candidate;
            host_only = false;
        } else if attr_name.eq_ignore_ascii_case("path") {
            if let Some(val) = attr_value
                && val.starts_with('/')
            {
                path = String::from(val);
            }
        } else if attr_name.eq_ignore_ascii_case("max-age") {
            if let Some(val) = attr_value
                && let Ok(seconds) = val.parse::<i64>()
            {
                let exp = if seconds <= 0 {
                    0
                } else {
                    now_ms.saturating_add(
                        u64::try_from(seconds)
                            .unwrap_or(u64::MAX)
                            .saturating_mul(1_000),
                    )
                };
                max_age_expires = Some(exp);
            }
        } else if attr_name.eq_ignore_ascii_case("expires") {
            if let Some(val) = attr_value
                && let Some(ms) = date::parse_cookie_expires_ms(val)
            {
                expires_attr = Some(ms);
            }
        } else if attr_name.eq_ignore_ascii_case("secure") {
            secure = true;
        }
    }

    Some(CookieRecord {
        name: String::from(name),
        value: String::from(value),
        domain,
        host_only,
        path,
        secure,
        expires_at_ms: max_age_expires.or(expires_attr),
        inserted_order: 0,
    })
}

pub(super) fn domain_acceptable(domain: &str) -> bool {
    domain == "localhost" || domain.contains('.') || domain.parse::<std::net::IpAddr>().is_ok()
}

pub(super) fn default_path(request_path: &str) -> String {
    match request_path.rfind('/') {
        Some(0) | None => String::from("/"),
        Some(index) => String::from(&request_path[..index]),
    }
}

pub(super) fn path_matches(cookie_path: &str, request_path: &str) -> bool {
    if request_path == cookie_path {
        return true;
    }
    request_path.starts_with(cookie_path)
        && (cookie_path.ends_with('/')
            || request_path.as_bytes().get(cookie_path.len()) == Some(&b'/'))
}
