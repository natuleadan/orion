//! Version source strategies: URI segment, explicit header, and media type.
//!
//! The header wins over the media type, which wins over the path; each source
//! is normalized to the same [`ApiVersion`] used by header negotiation.

use orion_security::canonicalize_path;

use crate::versioning::ApiVersion;

/// Where an API version was declared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "closed set of version sources")]
pub enum VersionStrategy {
    /// Version encoded as a path segment (`/v2/orders`).
    Uri,
    /// Version carried by `Accept-Version`.
    Header,
    /// Version carried by `version=` in `Accept`/`Content-Type`.
    MediaType,
}

impl VersionStrategy {
    /// Returns the canonical strategy name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Uri => "uri",
            Self::Header => "header",
            Self::MediaType => "media-type",
        }
    }

    /// Extracts a version from a request path, ignoring the query string.
    ///
    /// The path is canonicalized first, so traversal and double-encoded
    /// segments cannot smuggle a version. Any path segment may carry it,
    /// including after a route group prefix (`/api/v2/orders`).
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_transport_rest::{ApiVersion, VersionStrategy};
    ///
    /// assert_eq!(
    ///     VersionStrategy::from_path("/api/v2/orders?x=1"),
    ///     Some(ApiVersion::new(2))
    /// );
    /// ```
    #[must_use]
    pub fn from_path(path: &str) -> Option<ApiVersion> {
        let without_query = path.split('?').next().unwrap_or(path);
        let canonical = canonicalize_path(without_query).ok()?;
        canonical.split('/').find_map(parse_uri_version_segment)
    }

    /// Extracts `version=` from a media type value.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_transport_rest::{ApiVersion, VersionStrategy};
    ///
    /// assert_eq!(
    ///     VersionStrategy::from_media_type("application/json; version=V2"),
    ///     Some(ApiVersion::new(2))
    /// );
    /// ```
    #[must_use]
    pub fn from_media_type(value: &str) -> Option<ApiVersion> {
        for parameter in value.split(';').skip(1) {
            if let Some((name, raw)) = parameter.trim().split_once('=')
                && name.eq_ignore_ascii_case("version")
                && let Some(version) = parse_version(raw.trim().trim_matches('"'))
            {
                return Some(version);
            }
        }
        None
    }

    /// Resolves the version with precedence header > media type > path.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_transport_rest::{ApiVersion, VersionStrategy};
    ///
    /// assert_eq!(
    ///     VersionStrategy::resolve(Some("v3"), "/v2/x", Some("application/json; version=v1")),
    ///     Some(ApiVersion::new(3))
    /// );
    /// ```
    #[must_use]
    pub fn resolve(
        header: Option<&str>,
        path: &str,
        media_type: Option<&str>,
    ) -> Option<ApiVersion> {
        if let Some(value) = header
            && let Some(version) = parse_version(value)
        {
            return Some(version);
        }
        if let Some(value) = media_type
            && let Some(version) = Self::from_media_type(value)
        {
            return Some(version);
        }
        Self::from_path(path)
    }
}

fn parse_uri_version_segment(segment: &str) -> Option<ApiVersion> {
    let digits = segment
        .strip_prefix('v')
        .or_else(|| segment.strip_prefix('V'))?;
    if digits.is_empty()
        || (digits.len() > 1 && digits.starts_with('0'))
        || !digits.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    parse_version(segment)
}

fn parse_version(value: &str) -> Option<ApiVersion> {
    let lowered = value.trim().to_ascii_lowercase();
    ApiVersion::try_from(lowered.as_str()).ok()
}
