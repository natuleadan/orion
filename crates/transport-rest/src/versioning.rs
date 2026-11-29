//! API version negotiation, media types and retirement signalling.

use std::collections::BTreeMap;
use std::fmt;

use crate::error::RestError;

/// Major API version carried by `Accept-Version`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ApiVersion(u16);

impl ApiVersion {
    /// Creates a version from its numeric identifier.
    pub const fn new(value: u16) -> Self {
        Self(value)
    }

    /// Returns the numeric identifier.
    pub const fn get(self) -> u16 {
        self.0
    }
}

impl TryFrom<&str> for ApiVersion {
    type Error = RestError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        let trimmed = value.trim();
        let digits = trimmed.strip_prefix('v').unwrap_or(trimmed);
        let parsed = digits
            .parse::<u16>()
            .map_err(|_err| RestError::BadRequest("invalid api version"))?;
        Ok(Self(parsed))
    }
}

impl fmt::Display for ApiVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "v{}", self.0)
    }
}

/// Canonical response media types accepted by the REST layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "closed media type set")]
pub enum MediaType {
    /// `application/json`.
    Json,
    /// `application/problem+json`.
    ProblemJson,
    /// `text/event-stream`.
    EventStream,
    /// `application/octet-stream`.
    OctetStream,
}

impl MediaType {
    /// Returns the canonical header value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "application/json",
            Self::ProblemJson => "application/problem+json",
            Self::EventStream => "text/event-stream",
            Self::OctetStream => "application/octet-stream",
        }
    }
}

/// Parses a single `Accept` media type, ignoring parameters and quality values.
///
/// # Errors
///
/// Returns [`RestError::NotAcceptable`] for an unsupported media type.
pub fn parse_media_type(value: &str) -> Result<MediaType, RestError> {
    let base = value.split(';').next().unwrap_or("").trim();
    match base {
        "application/json" => Ok(MediaType::Json),
        "application/problem+json" => Ok(MediaType::ProblemJson),
        "text/event-stream" => Ok(MediaType::EventStream),
        "application/octet-stream" => Ok(MediaType::OctetStream),
        _ => Err(RestError::NotAcceptable),
    }
}

/// Selects a supported version, signalling retired versions with `410`.
///
/// # Errors
///
/// Returns [`RestError::Gone`] for a retired version and
/// [`RestError::NotAcceptable`] for an unknown future version.
pub fn negotiate_version(
    requested: Option<&str>,
    supported: &[ApiVersion],
) -> Result<ApiVersion, RestError> {
    let Some(header) = requested else {
        return supported.iter().max().copied().ok_or(RestError::NotAcceptable);
    };
    let wanted = ApiVersion::try_from(header.split(',').next().unwrap_or(header).trim())?;
    if supported.contains(&wanted) {
        return Ok(wanted);
    }
    if supported.iter().any(|v| *v > wanted) {
        return Err(RestError::Gone);
    }
    Err(RestError::NotAcceptable)
}

/// Builds `Deprecation` and `Sunset` headers for a version being retired.
pub fn deprecation_headers(version: ApiVersion, sunset_secs: u64) -> BTreeMap<String, String> {
    BTreeMap::from([
        (String::from("deprecation"), String::from("true")),
        (
            String::from("sunset"),
            format!("{sunset_secs}"),
        ),
        (String::from("accept-version"), version.to_string()),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn supported() -> [ApiVersion; 2] {
        [ApiVersion::new(2), ApiVersion::new(3)]
    }

    #[test]
    fn absent_header_selects_highest_supported() {
        assert_eq!(negotiate_version(None, &supported()).expect("v3"), ApiVersion::new(3));
    }

    #[test]
    fn explicit_supported_version_is_preserved() {
        assert_eq!(
            negotiate_version(Some("v2"), &supported()).expect("v2"),
            ApiVersion::new(2)
        );
    }

    #[test]
    fn retired_version_maps_to_gone() {
        let err = negotiate_version(Some("1"), &supported()).expect_err("gone");
        assert_eq!(err, RestError::Gone);
        assert_eq!(err.status_code(), 410);
    }

    #[test]
    fn future_version_is_not_acceptable() {
        let err = negotiate_version(Some("9"), &supported()).expect_err("not acceptable");
        assert_eq!(err, RestError::NotAcceptable);
    }

    #[test]
    fn malformed_version_is_bad_request() {
        let err = negotiate_version(Some("nope"), &supported()).expect_err("bad request");
        assert!(matches!(err, RestError::BadRequest(_)));
    }

    #[test]
    fn media_types_parse_without_parameters() {
        assert_eq!(
            parse_media_type("application/problem+json; charset=utf-8").expect("parsed"),
            MediaType::ProblemJson
        );
        assert_eq!(MediaType::EventStream.as_str(), "text/event-stream");
    }

    #[test]
    fn unknown_media_type_is_not_acceptable() {
        assert_eq!(
            parse_media_type("image/png").expect_err("rejected"),
            RestError::NotAcceptable
        );
    }

    #[test]
    fn deprecation_headers_include_sunset() {
        let headers = deprecation_headers(ApiVersion::new(2), 1_900_000_000);
        assert_eq!(headers.get("deprecation").map(String::as_str), Some("true"));
        assert_eq!(headers.get("sunset").map(String::as_str), Some("1900000000"));
    }
}
