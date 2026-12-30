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

impl core::str::FromStr for ApiVersion {
    type Err = RestError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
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

/// Version requirement for a route, including version-neutral endpoints that omit `/vN`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum VersionRequirement {
    /// Accepts any or no API version and omits `/vN` from formatted paths.
    #[default]
    Neutral,
    /// Requires a single exact API version.
    Exact(ApiVersion),
    /// Accepts any version in the list.
    AnyOf(Vec<ApiVersion>),
}

impl VersionRequirement {
    /// Returns `true` when `resolved` satisfies this version requirement.
    #[must_use]
    pub fn matches(&self, resolved: Option<ApiVersion>) -> bool {
        match self {
            Self::Neutral => true,
            Self::Exact(expected) => resolved == Some(*expected),
            Self::AnyOf(allowed) => resolved.is_some_and(|v| allowed.contains(&v)),
        }
    }

    /// Joins `global_prefix`, optional `/vN`, and `route_path` without double slashes.
    #[must_use]
    pub fn build_path(&self, global_prefix: &str, route_path: &str) -> String {
        let mut segments: Vec<String> = Vec::new();
        for seg in global_prefix.split('/').filter(|s| !s.is_empty()) {
            segments.push(String::from(seg));
        }
        match self {
            Self::Neutral => {}
            Self::Exact(v) => segments.push(v.to_string()),
            Self::AnyOf(list) => {
                if let Some(first) = list.first() {
                    segments.push(first.to_string());
                }
            }
        }
        for seg in route_path.split('/').filter(|s| !s.is_empty()) {
            segments.push(String::from(seg));
        }
        if segments.is_empty() {
            String::from("/")
        } else {
            format!("/{}", segments.join("/"))
        }
    }
}

#[cfg(test)]
mod requirement_tests {
    use super::{ApiVersion, VersionRequirement};

    #[test]
    fn neutral_version_omits_vn_and_avoids_double_slashes() {
        assert!(VersionRequirement::Neutral.matches(None));
        assert!(VersionRequirement::Neutral.matches(Some(ApiVersion::new(2))));
        assert_eq!(VersionRequirement::Neutral.build_path("/api", "/health"), "/api/health");
        assert_eq!(VersionRequirement::Neutral.build_path("/", "/health"), "/health");
        assert_eq!(VersionRequirement::Exact(ApiVersion::new(1)).build_path("/", "/users"), "/v1/users");
        assert_eq!(VersionRequirement::Exact(ApiVersion::new(1)).build_path("", "users"), "/v1/users");
        assert!(VersionRequirement::AnyOf(vec![ApiVersion::new(1), ApiVersion::new(2)]).matches(Some(ApiVersion::new(2))));
        assert!(!VersionRequirement::Exact(ApiVersion::new(2)).matches(Some(ApiVersion::new(1))));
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
    let wanted = header.split(',').next().unwrap_or(header).trim().parse()?;
    if supported.contains(&wanted) {
        return Ok(wanted);
    }
    if supported.iter().any(|v| *v > wanted) {
        return Err(RestError::Gone);
    }
    Err(RestError::NotAcceptable)
}

/// Builds `Deprecation` and `Sunset` headers for a version being retired.
///
/// The version is already deprecated (`@0`); `Sunset` carries the removal
/// time as an HTTP-date.
pub fn deprecation_headers(version: ApiVersion, sunset_secs: u64) -> BTreeMap<String, String> {
    BTreeMap::from([
        (String::from("deprecation"), String::from("@0")),
        (
            String::from("sunset"),
            format_http_date_utc(sunset_secs),
        ),
        (String::from("accept-version"), version.to_string()),
    ])
}

/// Formats unix seconds as an HTTP-date (`Sun, 17 Mar 2030 17:46:40 GMT`).
#[must_use]
pub fn format_http_date_utc(secs: u64) -> String {
    const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = i64::try_from(secs / 86_400).unwrap_or(i64::MAX);
    let tod = secs % 86_400;
    // Civil-from-days (Howard Hinnant's algorithm), proleptic Gregorian.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    let weekday = WEEKDAYS[usize::try_from((days + 4).rem_euclid(7)).unwrap_or(0)];
    format!(
        "{weekday}, {day:02} {} {year} {:02}:{:02}:{:02} GMT",
        MONTHS[usize::try_from(month - 1).unwrap_or(0)],
        tod / 3_600,
        (tod % 3_600) / 60,
        tod % 60,
    )
}

/// Deprecation signal for one route or version: when it was deprecated,
/// when it stops responding, and optional documentation/successor links
/// (RFC 9745 / RFC 8594 shape).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeprecationNotice {
    deprecated_at_unix: u64,
    sunset_unix: u64,
    documentation: Option<String>,
    successor: Option<String>,
}

impl DeprecationNotice {
    /// Creates a notice deprecated at `deprecated_at_unix`, removed at
    /// `sunset_unix` (both unix seconds).
    #[must_use]
    pub const fn new(deprecated_at_unix: u64, sunset_unix: u64) -> Self {
        Self {
            deprecated_at_unix,
            sunset_unix,
            documentation: None,
            successor: None,
        }
    }

    /// Adds the documentation link (`rel="deprecation"`); unsafe targets
    /// (per the redirect target validator) are ignored.
    #[must_use]
    pub fn with_documentation(mut self, url: &str) -> Self {
        if crate::redirect::validate_redirect_target(url).is_ok() {
            self.documentation = Some(String::from(url));
        }
        self
    }

    /// Adds the successor link (`rel="successor-version"`); unsafe targets
    /// are ignored.
    #[must_use]
    pub fn with_successor(mut self, url: &str) -> Self {
        if crate::redirect::validate_redirect_target(url).is_ok() {
            self.successor = Some(String::from(url));
        }
        self
    }

    /// Renders the `(name, value)` response headers for this notice.
    /// `Sunset` is omitted when it precedes the deprecation time.
    #[must_use]
    pub fn headers(&self) -> Vec<(String, String)> {
        let mut headers = vec![
            (String::from("deprecation"), format!("@{}", self.deprecated_at_unix)),
        ];
        if self.sunset_unix >= self.deprecated_at_unix {
            headers.push((String::from("sunset"), format_http_date_utc(self.sunset_unix)));
        }
        let mut links: Vec<String> = Vec::new();
        if let Some(doc) = &self.documentation {
            links.push(format!("<{doc}>; rel=\"deprecation\""));
        }
        if let Some(successor) = &self.successor {
            links.push(format!("<{successor}>; rel=\"successor-version\""));
        }
        if !links.is_empty() {
            headers.push((String::from("link"), links.join(", ")));
        }
        headers
    }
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
        assert_eq!(headers.get("deprecation").map(String::as_str), Some("@0"));
        assert_eq!(headers.get("sunset").map(String::as_str), Some("Sun, 17 Mar 2030 17:46:40 GMT"));
        assert_eq!(headers.get("accept-version").map(String::as_str), Some("v2"));
    }
}
