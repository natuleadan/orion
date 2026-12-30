//! Dirty-tracked HTTP `CookieJar` with optional [`orion_security::SignedCookieKeyring`] support.

use std::collections::BTreeMap;

use orion_security::{SecurityError, SignedCookieKeyring, VerifiedCookie};

use crate::respond::CookieAttrs;

#[derive(Debug, Clone)]
enum CookieMutation {
    Set(String, CookieAttrs),
    Remove(CookieAttrs),
}

/// Request/response cookie jar emitting `Set-Cookie` headers only for mutated entries.
#[derive(Debug, Clone, Default)]
pub struct CookieJar {
    inbound: BTreeMap<String, String>,
    dirty: BTreeMap<String, CookieMutation>,
}

impl CookieJar {
    /// Creates an empty cookie jar.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            inbound: BTreeMap::new(),
            dirty: BTreeMap::new(),
        }
    }

    /// Parses an inbound `Cookie` header value into the clean (non-dirty) jar state.
    #[must_use]
    pub fn from_cookie_header(header: &str) -> Self {
        let mut inbound = BTreeMap::new();
        for pair in header.split(';') {
            if let Some((raw_k, raw_v)) = pair.split_once('=') {
                let k = raw_k.trim();
                let v = raw_v.trim();
                if !k.is_empty() {
                    inbound.insert(String::from(k), String::from(v));
                }
            }
        }
        Self { inbound, dirty: BTreeMap::new() }
    }

    /// Reads the current value of `name` (reflecting pending dirty sets/removals).
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        match self.dirty.get(name) {
            Some(CookieMutation::Set(val, _)) => Some(val.as_str()),
            Some(CookieMutation::Remove(_)) => None,
            None => self.inbound.get(name).map(String::as_str),
        }
    }

    /// Reads and verifies a signed cookie using `keyring`.
    ///
    /// # Errors
    ///
    /// Returns [`SecurityError::InvalidCookieSignature`] if the cookie is missing or invalid.
    pub fn get_signed(
        &self,
        name: &str,
        keyring: &SignedCookieKeyring,
    ) -> Result<VerifiedCookie, SecurityError> {
        let raw = self.get(name).ok_or(SecurityError::InvalidCookieSignature)?;
        keyring.verify(name, raw)
    }

    /// Marks `name` dirty with `value` and `attrs`.
    pub fn set(&mut self, name: impl Into<String>, value: impl Into<String>, attrs: CookieAttrs) {
        self.dirty
            .insert(name.into(), CookieMutation::Set(value.into(), attrs));
    }

    /// Signs `(name, value)` with `keyring` and marks `name` dirty.
    pub fn set_signed(
        &mut self,
        name: impl Into<String>,
        value: &str,
        attrs: CookieAttrs,
        keyring: &SignedCookieKeyring,
    ) {
        let key = name.into();
        let signed = keyring.sign(&key, value);
        self.dirty.insert(key, CookieMutation::Set(signed, attrs));
    }

    /// Marks `name` dirty for removal (`Max-Age=0`).
    pub fn remove(&mut self, name: impl Into<String>, attrs: CookieAttrs) {
        self.dirty.insert(name.into(), CookieMutation::Remove(attrs));
    }

    /// Returns `true` when at least one cookie was added, updated, or removed.
    #[must_use]
    pub fn is_dirty(&self) -> bool {
        !self.dirty.is_empty()
    }

    /// Renders `Set-Cookie` header values strictly for dirty entries (leaving clean cookies untouched).
    #[must_use]
    pub fn render_set_cookie_headers(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(self.dirty.len());
        for (name, mutation) in &self.dirty {
            let safe_name = sanitize_cookie_name(name);
            if safe_name.is_empty() {
                continue;
            }
            match mutation {
                CookieMutation::Set(val, attrs) => {
                    out.push(format_set_cookie(&safe_name, val, attrs, None));
                }
                CookieMutation::Remove(attrs) => {
                    out.push(format_set_cookie(&safe_name, "", attrs, Some(0)));
                }
            }
        }
        out
    }
}

fn sanitize_cookie_name(raw: &str) -> String {
    raw.chars()
        .filter(|ch| {
            ch.is_ascii_graphic()
                && !matches!(
                    ch,
                    '(' | ')' | '<' | '>' | '@' | ',' | ';' | ':' | '\\' | '"' | '/' | '[' | ']' | '?' | '=' | '{' | '}'
                )
        })
        .collect()
}

fn sanitize_cookie_value(raw: &str) -> String {
    raw.chars()
        .filter(|ch| {
            ch.is_ascii()
                && !ch.is_control()
                && !matches!(ch, ' ' | '"' | ',' | ';' | '\\')
        })
        .collect()
}

fn format_set_cookie(
    name: &str,
    value: &str,
    attrs: &CookieAttrs,
    override_max_age: Option<u64>,
) -> String {
    let effective = match override_max_age {
        Some(secs) => attrs.clone().max_age_secs(secs),
        None => attrs.clone(),
    };
    let safe_val = sanitize_cookie_value(value);
    format!("{name}={safe_val}{}", effective.render_suffix())
}

#[cfg(test)]
mod tests {
    use super::CookieJar;
    use crate::respond::CookieAttrs;
    use orion_security::SignedCookieKeyring;

    #[test]
    fn emits_set_cookie_only_for_dirty_entries_and_supports_signed_cookies() {
        let keyring = SignedCookieKeyring::new("k.1;bad", [0x33; 32]);
        let mut jar = CookieJar::from_cookie_header("theme=dark; lang=en");
        assert!(!jar.is_dirty());
        assert_eq!(jar.get("theme"), Some("dark"));
        assert_eq!(jar.render_set_cookie_headers().len(), 0);

        jar.set_signed("sid", "u-99; Admin=1\r\nX-Evil: 1", CookieAttrs::default(), &keyring);
        jar.set("raw\r\nname", "val; Domain=evil.test\r\nX-Bad: 1", CookieAttrs::default());
        jar.remove("lang", CookieAttrs::default());
        assert!(jar.is_dirty());
        assert_eq!(jar.get("lang"), None);
        assert_eq!(
            jar.get_signed("sid", &keyring).expect("verified").value,
            "u-99; Admin=1\r\nX-Evil: 1"
        );
        let headers = jar.render_set_cookie_headers();
        assert_eq!(headers.len(), 3, "only dirty cookies emitted (theme untouched)");
        for h in &headers {
            assert!(!h.contains('\r') && !h.contains('\n') && !h.contains('\0'));
        }
        assert!(headers.iter().any(|h| h.starts_with("lang=; ") && h.contains("Max-Age=0")));
        assert!(headers.iter().any(|h| h.starts_with("sid=v1.k1bad.")));
        assert!(headers.iter().any(|h| h.starts_with("rawname=valDomain=evil.testX-Bad:1;")));
    }
}
