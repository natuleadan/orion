//! Validated [`SessionId`] newtype and fluent `Set-Cookie` header builder.

use alloc::string::String;
use core::fmt::{self, Write as _};

use crate::error::AccessFailure;
use orion_contracts::EntropySource;
use crate::session::{CookieFlags, validate_cookie_policy};

const MAX_SESSION_ID_BYTES: usize = 256;

/// Validated opaque session identifier restricting characters to `[A-Za-z0-9_.-]`.
///
/// Guarantees a [`SessionId`] never injects whitespace, `;`, control characters
/// or CRLF sequences into headers, logs or cookie attributes.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SessionId(String);

impl SessionId {
    /// Validates and wraps `raw` as a [`SessionId`].
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::InvalidInput`] if empty, longer than `256` bytes or
    /// containing bytes outside `[A-Za-z0-9_.-]`.
    pub fn new(raw: impl Into<String>) -> Result<Self, AccessFailure> {
        Self::new_with_limit(raw, MAX_SESSION_ID_BYTES)
    }

    /// Validates and wraps `raw` under a caller-chosen byte limit.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::InvalidInput`] if empty, longer than
    /// `max_bytes` bytes or containing bytes outside `[A-Za-z0-9_.-]`.
    pub fn new_with_limit(raw: impl Into<String>, max_bytes: usize) -> Result<Self, AccessFailure> {
        let value = raw.into();
        if value.is_empty() || value.len() > max_bytes {
            return Err(AccessFailure::InvalidInput);
        }
        if !value
            .bytes()
            .all(|byte| matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-'))
        {
            return Err(AccessFailure::InvalidInput);
        }
        Ok(Self(value))
    }

    /// Generates a validated identifier from `entropy` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::InvalidInput`] if the encoded identifier fails validation.
    pub fn from_entropy(entropy: &mut impl EntropySource) -> Result<Self, AccessFailure> {
        let mut bytes = [0_u8; 24];
        entropy.fill_bytes(&mut bytes);
        Self::new(crate::b64url_encode(&bytes))
    }

    /// Returns the validated session identifier slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionId(<redacted>)")
    }
}

impl AsRef<str> for SessionId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Cookie `SameSite` policy emitted by [`SessionCookieBuilder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum SameSitePolicy {
    /// `SameSite=Strict` (default).
    #[default]
    Strict,
    /// `SameSite=Lax`.
    Lax,
    /// `SameSite=None` (requires [`CookieTransport::Secure`]).
    None,
    /// The `SameSite` attribute is omitted from the emitted cookie.
    Omitted,
}

impl SameSitePolicy {
    const fn as_str(self) -> Option<&'static str> {
        match self {
            Self::Strict => Some("Strict"),
            Self::Lax => Some("Lax"),
            Self::None => Some("None"),
            Self::Omitted => None,
        }
    }
}

/// Transport requirement flag for [`SessionCookieBuilder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum CookieTransport {
    /// Emits `Secure` attribute (default).
    #[default]
    Secure,
    /// Omits `Secure` for local non-TLS development only (incompatible with `__Host-` and `SameSite=None`).
    InsecureDev,
}

/// Script visibility flag for [`SessionCookieBuilder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum CookieScriptAccess {
    /// Emits `HttpOnly` attribute (default).
    #[default]
    HttpOnly,
    /// Omits `HttpOnly` so client script can read non-session cookies when explicitly requested.
    ScriptReadable,
}

/// Hardened fluent builder for `Set-Cookie` session headers (`no_std`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionCookieBuilder {
    name: String,
    path: String,
    domain: Option<String>,
    max_age_secs: Option<u64>,
    same_site: SameSitePolicy,
    transport: CookieTransport,
    script_access: CookieScriptAccess,
}

impl Default for SessionCookieBuilder {
    fn default() -> Self {
        Self::new("__Host-session")
    }
}

impl SessionCookieBuilder {
    /// Starts a hardened builder for cookie `name` (`HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`).
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            path: String::from("/"),
            domain: None,
            max_age_secs: None,
            same_site: SameSitePolicy::Strict,
            transport: CookieTransport::Secure,
            script_access: CookieScriptAccess::HttpOnly,
        }
    }

    /// Sets the `Path` attribute.
    #[must_use]
    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        self.path = path.into();
        self
    }

    /// Sets the `Domain` attribute (forbidden for `__Host-` prefixed names).
    #[must_use]
    pub fn with_domain(mut self, domain: impl Into<String>) -> Self {
        self.domain = Some(domain.into());
        self
    }

    /// Sets the `Max-Age` attribute in seconds.
    #[must_use]
    pub const fn with_max_age_secs(mut self, max_age_secs: u64) -> Self {
        self.max_age_secs = Some(max_age_secs);
        self
    }

    /// Sets `SameSite` policy.
    #[must_use]
    pub const fn with_same_site(mut self, policy: SameSitePolicy) -> Self {
        self.same_site = policy;
        self
    }

    /// Controls whether the `Secure` attribute is emitted.
    #[must_use]
    pub const fn with_transport(mut self, transport: CookieTransport) -> Self {
        self.transport = transport;
        self
    }

    /// Controls whether the `HttpOnly` attribute is emitted.
    #[must_use]
    pub const fn with_script_access(mut self, script_access: CookieScriptAccess) -> Self {
        self.script_access = script_access;
        self
    }

    /// Validates all cookie attributes and renders a `Set-Cookie` header value for `id`.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::InvalidInput`] on unsafe characters or
    /// [`AccessFailure::InvalidCookiePolicy`] on insecure cookie policy combinations.
    pub fn build(&self, id: &SessionId) -> Result<String, AccessFailure> {
        self.format_header(id.as_str(), self.max_age_secs)
    }

    /// Renders the `Set-Cookie` header with `Max-Age` derived from the
    /// record deadline: the earlier of idle and absolute expiry minus
    /// `now_secs` (saturating at zero). Rotating with the refreshed record
    /// therefore never extends the cookie past the absolute deadline.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_auth::session_store::SessionRecord;
    /// use orion_auth::{SessionCookieBuilder, SessionId};
    ///
    /// let builder = SessionCookieBuilder::new("__Host-session");
    /// let record = SessionRecord { subject: String::from("user-1"), abs_expires_at: 1_000, idle_expires_at: 5_000 };
    /// let header = builder.build_with_record(&SessionId::new("abc123").expect("id"), &record, 400).expect("header");
    /// assert!(header.contains("Max-Age=600"), "{header}");
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::InvalidInput`] on unsafe characters or
    /// [`AccessFailure::InvalidCookiePolicy`] on insecure cookie policy combinations.
    pub fn build_with_record(
        &self,
        id: &SessionId,
        record: &crate::session_store::SessionRecord,
        now_secs: u64,
    ) -> Result<String, AccessFailure> {
        let deadline = record.idle_expires_at.min(record.abs_expires_at);
        let max_age = deadline.saturating_sub(now_secs);
        self.format_header(id.as_str(), Some(max_age))
    }

    /// Renders a clearing `Set-Cookie` header (`Max-Age=0`) under the same validated policy.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::InvalidInput`] on unsafe characters or
    /// [`AccessFailure::InvalidCookiePolicy`] on insecure cookie policy combinations.
    pub fn build_clear(&self) -> Result<String, AccessFailure> {
        self.format_header("", Some(0))
    }

    fn validate(&self) -> Result<(), AccessFailure> {
        if !is_cookie_name(&self.name) || !is_attr_safe(&self.path) {
            return Err(AccessFailure::InvalidInput);
        }
        if let Some(ref domain) = self.domain
            && !is_attr_safe(domain)
        {
            return Err(AccessFailure::InvalidInput);
        }
        let secure = self.transport == CookieTransport::Secure;
        let http_only = self.script_access == CookieScriptAccess::HttpOnly;
        if self.same_site == SameSitePolicy::None && !secure {
            return Err(AccessFailure::InvalidCookiePolicy);
        }
        validate_cookie_policy(
            self.name.as_str(),
            self.path.as_str(),
            CookieFlags {
                secure,
                http_only,
                has_domain: self.domain.is_some(),
            },
        )
    }

    fn format_header(&self, value: &str, max_age: Option<u64>) -> Result<String, AccessFailure> {
        self.validate()?;
        let mut out = String::new();
        let _ = write!(out, "{}={value}; Path={}", self.name, self.path);
        if let Some(ref domain) = self.domain {
            let _ = write!(out, "; Domain={domain}");
        }
        if let Some(secs) = max_age {
            let _ = write!(out, "; Max-Age={secs}");
        }
        if self.script_access == CookieScriptAccess::HttpOnly {
            out.push_str("; HttpOnly");
        }
        if self.transport == CookieTransport::Secure {
            out.push_str("; Secure");
        }
        if let Some(value) = self.same_site.as_str() {
            let _ = write!(out, "; SameSite={value}");
        }
        Ok(out)
    }
}

fn is_cookie_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_graphic()
                && !matches!(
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
}

fn is_attr_safe(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|b| (0x20..=0x7e).contains(&b) && b != b';')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_id_accepts_safe_tokens_and_rejects_injection() {
        let id = SessionId::new("ses_abc-123.XYZ").expect("valid id");
        assert_eq!(id.as_str(), "ses_abc-123.XYZ");
        for bad in ["", "a; Path=/", "a\r\nb", "a b", &"x".repeat(257)] {
            assert_eq!(SessionId::new(bad), Err(AccessFailure::InvalidInput), "rejected {bad:?}");
        }
    }

    #[test]
    fn cookie_builder_enforces_host_prefix_and_formats_clearing() {
        let id = SessionId::new("ses_123").expect("id");
        let built = SessionCookieBuilder::default().with_max_age_secs(3_600).build(&id).expect("host cookie");
        assert_eq!(built, "__Host-session=ses_123; Path=/; Max-Age=3600; HttpOnly; Secure; SameSite=Strict");
        let cleared = SessionCookieBuilder::default().build_clear().expect("clear");
        assert_eq!(cleared, "__Host-session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict");

        assert_eq!(
            SessionCookieBuilder::default().with_domain("example.com").build(&id),
            Err(AccessFailure::InvalidCookiePolicy)
        );
        assert_eq!(
            SessionCookieBuilder::default()
                .with_transport(CookieTransport::InsecureDev)
                .build(&id),
            Err(AccessFailure::InvalidCookiePolicy)
        );
        assert_eq!(
            SessionCookieBuilder::new("sid")
                .with_same_site(SameSitePolicy::None)
                .with_transport(CookieTransport::InsecureDev)
                .build(&id),
            Err(AccessFailure::InvalidCookiePolicy)
        );
        for bad_name in ["bad\"name", "bad\\name", "bad(name"] {
            assert_eq!(
                SessionCookieBuilder::new(bad_name).build(&id),
                Err(AccessFailure::InvalidInput),
                "rejected rfc6265 separator in {bad_name:?}"
            );
        }
    }

    #[test]
    fn build_with_record_caps_max_age_at_the_earlier_deadline() {
        use crate::session_store::SessionRecord;
        let builder = SessionCookieBuilder::new("__Host-session");
        let id = SessionId::new("abc123").expect("id");
        let record = SessionRecord {
            subject: String::from("user-1"),
            abs_expires_at: 1_000,
            idle_expires_at: 5_000,
        };
        let header = builder.build_with_record(&id, &record, 400).expect("header");
        assert!(header.contains("Max-Age=600"), "absolute deadline caps: {header}");
        // Idle earlier than absolute: idle wins.
        let idle_soon = SessionRecord { idle_expires_at: 700, ..record.clone() };
        let header = builder.build_with_record(&id, &idle_soon, 400).expect("header");
        assert!(header.contains("Max-Age=300"), "idle deadline caps: {header}");
        // Expired record saturates to zero instead of wrapping.
        let header = builder.build_with_record(&id, &record, 9_999).expect("header");
        assert!(header.contains("Max-Age=0"), "expired saturates: {header}");
    }

    #[test]
    fn same_site_omitted_leaves_out_the_attribute() {
        let id = SessionId::new("ses_123").expect("id");
        let disabled = SessionCookieBuilder::new("sid")
            .with_transport(CookieTransport::InsecureDev)
            .with_same_site(SameSitePolicy::Omitted)
            .build(&id)
            .expect("header");
        assert!(!disabled.contains("SameSite"), "omitted leaves out the attribute: {disabled}");
        let lax = SessionCookieBuilder::new("sid")
            .with_transport(CookieTransport::InsecureDev)
            .with_same_site(SameSitePolicy::Lax)
            .build(&id)
            .expect("header");
        assert!(lax.contains("SameSite=Lax"), "lax still emitted: {lax}");
    }
}
