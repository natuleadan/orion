//! Pluggable request-level route constraints (host, version, header) over `(method, path)`.

use std::collections::BTreeMap;

/// Borrowed request metadata evaluated by a [`RouteConstraint`].
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct ConstraintContext<'a> {
    /// Request `Host` header value (without port normalization unless provided).
    pub host: Option<&'a str>,
    /// Negotiated API version token (e.g. `"v1"`), when present.
    pub version: Option<&'a str>,
    /// Lowercase request headers.
    pub headers: &'a BTreeMap<String, String>,
}

/// Pluggable predicate distinguishing routes registered on the same `(method, path)`.
pub trait RouteConstraint: Send + Sync {
    /// Stable diagnostic name for this constraint.
    fn name(&self) -> &'static str;

    /// Returns `true` when the request metadata satisfies this constraint.
    fn matches(&self, ctx: &ConstraintContext<'_>) -> bool;
}

/// Matches a literal host (ASCII case-insensitive, stripping optional `:port`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostConstraint {
    expected_host: String,
}

impl HostConstraint {
    /// Creates a host constraint matching `expected_host`.
    #[must_use]
    pub fn new(expected_host: impl Into<String>) -> Self {
        Self { expected_host: expected_host.into().to_ascii_lowercase() }
    }
}

impl RouteConstraint for HostConstraint {
    fn name(&self) -> &'static str {
        "host"
    }

    fn matches(&self, ctx: &ConstraintContext<'_>) -> bool {
        ctx.host.is_some_and(|raw| {
            let trimmed = raw.trim();
            let bare = if let Some(rest) = trimmed.strip_prefix('[') {
                rest.split(']').next().unwrap_or(trimmed)
            } else {
                trimmed.split(':').next().unwrap_or(trimmed)
            };
            let expected = self.expected_host.trim_matches(|c| c == '[' || c == ']');
            bare.eq_ignore_ascii_case(expected)
        })
    }
}

/// Matches an exact API version token (e.g. `"v2"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionConstraint {
    expected_version: String,
}

impl VersionConstraint {
    /// Creates a version constraint matching `expected_version`.
    #[must_use]
    pub fn new(expected_version: impl Into<String>) -> Self {
        Self { expected_version: expected_version.into().to_ascii_lowercase() }
    }
}

impl RouteConstraint for VersionConstraint {
    fn name(&self) -> &'static str {
        "version"
    }

    fn matches(&self, ctx: &ConstraintContext<'_>) -> bool {
        ctx.version
            .is_some_and(|v| v.trim().eq_ignore_ascii_case(&self.expected_version))
    }
}

/// Matches a specific lowercase request header name and exact value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderConstraint {
    header_name: String,
    expected_value: String,
}

impl HeaderConstraint {
    /// Creates a header constraint matching `header_name == expected_value`.
    #[must_use]
    pub fn new(header_name: impl Into<String>, expected_value: impl Into<String>) -> Self {
        Self {
            header_name: header_name.into().to_ascii_lowercase(),
            expected_value: expected_value.into(),
        }
    }
}

impl RouteConstraint for HeaderConstraint {
    fn name(&self) -> &'static str {
        "header"
    }

    fn matches(&self, ctx: &ConstraintContext<'_>) -> bool {
        ctx.headers
            .get(&self.header_name)
            .is_some_and(|actual| actual == &self.expected_value)
    }
}

#[cfg(test)]
mod tests {
    use super::{ConstraintContext, HeaderConstraint, HostConstraint, RouteConstraint, VersionConstraint};
    use std::collections::BTreeMap;

    #[test]
    fn built_in_route_constraints_match_host_version_and_header() {
        let mut headers = BTreeMap::new();
        headers.insert(String::from("x-region"), String::from("eu"));
        let ctx = ConstraintContext {
            host: Some("api.example.test:8443"),
            version: Some("v2"),
            headers: &headers,
        };
        assert!(HostConstraint::new("API.EXAMPLE.TEST").matches(&ctx));
        assert!(!HostConstraint::new("other.test").matches(&ctx));
        assert!(VersionConstraint::new("v2").matches(&ctx));
        assert!(!VersionConstraint::new("v1").matches(&ctx));
        assert!(HeaderConstraint::new("X-Region", "eu").matches(&ctx));
        assert!(!HeaderConstraint::new("X-Region", "us").matches(&ctx));
    }
}
