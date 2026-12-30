//! Structured cookie attributes for `super::Reply` cookies.

/// `SameSite` policy rendered on structured cookies.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum CookieSameSite {
    /// `SameSite=Lax`.
    Lax,
    /// `SameSite=Strict` (the structured-cookie default; flash cookies
    /// keep their own lax rendering).
    #[default]
    Strict,
    /// `SameSite=None` (requires `Secure` in browsers).
    NoneValue,
    /// No `SameSite` attribute is rendered.
    Omitted,
}

/// Attributes for structured cookies queued through
/// [`crate::respond::Reply::cookie_with_attrs`]. Defaults: `Path=/`,
/// `SameSite=Strict`, `HttpOnly` on, `Secure` off, no domain, no
/// max-age. `Secure` defaults off because `Reply` is
/// transport-agnostic; enable it when the response is delivered
/// over TLS.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CookieAttrs {
    /// Cookie path.
    path: String,
    /// Optional cookie domain.
    domain: Option<String>,
    /// Optional `Max-Age` in seconds.
    max_age_secs: Option<u64>,
    /// `SameSite` policy.
    same_site: CookieSameSite,
    /// Render the `Secure` attribute (enabled via [`Self::secure`]).
    secure: bool,
    /// Render the `HttpOnly` attribute (enabled by default; see
    /// [`Self::without_http_only`]).
    http_only: bool,
    /// Render the `Partitioned` attribute (also forces `Secure`).
    partitioned: bool,
}

impl Default for CookieAttrs {
    fn default() -> Self {
        Self {
            path: String::from("/"),
            domain: None,
            max_age_secs: None,
            same_site: CookieSameSite::Strict,
            secure: false,
            http_only: true,
            partitioned: false,
        }
    }
}

impl CookieAttrs {
    /// Sets the cookie path.
    #[must_use]
    pub fn path(mut self, path: impl Into<String>) -> Self {
        self.path = path.into();
        self
    }

    /// Sets the cookie domain.
    #[must_use]
    pub fn domain(mut self, domain: impl Into<String>) -> Self {
        self.domain = Some(domain.into());
        self
    }

    /// Sets `Max-Age` in seconds.
    #[must_use]
    pub fn max_age_secs(mut self, secs: u64) -> Self {
        self.max_age_secs = Some(secs);
        self
    }

    /// Sets the `SameSite` policy.
    #[must_use]
    pub const fn same_site(mut self, same_site: CookieSameSite) -> Self {
        self.same_site = same_site;
        self
    }

    /// Renders the `Secure` attribute.
    #[must_use]
    pub const fn secure(mut self) -> Self {
        self.secure = true;
        self
    }

    /// Renders the `HttpOnly` attribute (on by default).
    #[must_use]
    pub const fn http_only(mut self) -> Self {
        self.http_only = true;
        self
    }

    /// Renders the `Partitioned` attribute and forces `Secure`.
    #[must_use]
    pub const fn partitioned(mut self) -> Self {
        self.partitioned = true;
        self.secure = true;
        self
    }

    /// Removes the `HttpOnly` attribute.
    #[must_use]
    pub const fn without_http_only(mut self) -> Self {
        self.http_only = false;
        self
    }

    pub(crate) fn render_suffix(&self) -> String {
        let mut out = format!("; Path={}", sanitize_cookie_path(&self.path));
        if let Some(domain) = &self.domain {
            out.push_str("; Domain=");
            out.push_str(&sanitize_cookie_domain(domain));
        }
        if let Some(max_age) = self.max_age_secs {
            use core::fmt::Write as _;
            let _ = write!(out, "; Max-Age={max_age}");
        }
        match self.same_site {
            CookieSameSite::Lax => out.push_str("; SameSite=Lax"),
            CookieSameSite::Strict => out.push_str("; SameSite=Strict"),
            CookieSameSite::NoneValue => out.push_str("; SameSite=None"),
            CookieSameSite::Omitted => {}
        }
        if self.secure || self.partitioned || self.same_site == CookieSameSite::NoneValue {
            out.push_str("; Secure");
        }
        if self.partitioned {
            out.push_str("; Partitioned");
        }
        if self.http_only {
            out.push_str("; HttpOnly");
        }
        out
    }
}


impl super::Reply {
    /// Queues a structured cookie with `attrs` (the name is
    /// rendered through the cookie-token sanitizer; the value is
    /// percent-encoded like flash cookies).
    #[must_use]
    pub fn cookie_with_attrs(mut self, name: &str, value: &str, attrs: &CookieAttrs) -> Self {
        self.append_cookie(format!("{}={}{}", sanitize_cookie_token(name), super::encode_cookie_component(value), attrs.render_suffix()));
        self
    }

    /// Queues an expired cookie carrying the same Path/Domain (and
    /// policy attributes) as the cookie it replaces, so browsers
    /// drop the matching entry.
    #[must_use]
    pub fn expired_cookie(mut self, name: &str, attrs: &CookieAttrs) -> Self {
        let mut expired = attrs.clone();
        expired.max_age_secs = Some(0);
        self.append_cookie(format!(
            "{}=; Expires=Thu, 01 Jan 1970 00:00:00 GMT{}",
            sanitize_cookie_token(name),
            expired.render_suffix()
        ));
        self
    }

}

/// How a served file is offered to the client.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum FileDisposition {
    /// Download as an attachment (default).
    #[default]
    Attachment,
    /// Display inline when the client can render it.
    Inline,
}

/// Options for [`serve_file_with`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileServeOptions {
    /// Download name overriding the file basename.
    pub download_name: Option<String>,
    /// Offering disposition.
    pub disposition: FileDisposition,
}

/// Reads a file confined under `root` (same confinement as
/// [`super::file_response_in`]) into a response honoring `options`:
/// the download name is rendered through the download-header
/// sanitizer and the disposition becomes `attachment` or `inline`.
///
/// # Errors
///
/// Returns [`orion_contracts::ErrorKind::Internal`] when the confined path cannot be
/// read and [`orion_contracts::ErrorKind::InvalidInput`] when it escapes `root`.
#[cfg(feature = "rest")]
pub fn serve_file_with(
    root: &std::path::Path,
    relative: &std::path::Path,
    options: &FileServeOptions,
) -> Result<orion_contracts::OperationOutput, orion_contracts::DomainError> {
    let mut response = super::FileResponse::confined(root.to_path_buf(), relative.to_path_buf());
    if let Some(name) = &options.download_name {
        response = response.download_name(name.clone());
    }
    if options.disposition == FileDisposition::Inline {
        response = response.inline();
    }
    response.build()
}

fn sanitize_cookie_token(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '!' | '#' | '$' | '%' | '&' | '\'' | '*' | '+' | '-' | '.' | '^' | '_' | '`' | '|' | '~') {
                ch
            } else {
                '_'
            }
        })
        .collect()
}

fn sanitize_cookie_path(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .map(|ch| if ch.is_control() || ch == ';' { '_' } else { ch })
        .collect();
    if cleaned.starts_with('/') { cleaned } else { String::from("/") }
}

fn sanitize_cookie_domain(value: &str) -> String {
    value
        .trim_start_matches('.')
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-') { ch } else { '_' })
        .collect()
}
