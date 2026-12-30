//! Strict opt-in `POST` method override (`PUT`, `PATCH`, `DELETE`) evaluated after CSRF.

use std::collections::BTreeMap;

use orion_contracts::{DomainError, ErrorKind};

/// Opt-in configuration for HTTP method override on `POST` requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum MethodOverrideMode {
    /// Disable method override (default).
    #[default]
    Disabled,
    /// Accept `X-HTTP-Method-Override` header on `POST` requests.
    HeaderOnly,
    /// Accept `X-HTTP-Method-Override` header or `_method` query parameter on `POST` requests.
    HeaderAndQuery,
}

/// Strict allowlist of safe override targets from `POST`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MethodOverrideTarget {
    /// `PUT`.
    Put,
    /// `PATCH`.
    Patch,
    /// `DELETE`.
    Delete,
}

impl MethodOverrideTarget {
    /// Returns the canonical uppercase HTTP method name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }

    fn parse(raw: &str) -> Result<Self, DomainError> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("PUT") {
            Ok(Self::Put)
        } else if trimmed.eq_ignore_ascii_case("PATCH") {
            Ok(Self::Patch)
        } else if trimmed.eq_ignore_ascii_case("DELETE") {
            Ok(Self::Delete)
        } else {
            Err(DomainError::new(
                ErrorKind::InvalidInput,
                "METHOD_OVERRIDE_INVALID",
                "method override target not allowed",
            ))
        }
    }
}

/// Resolves an opt-in method override for a `POST` request (must run strictly after CSRF).
///
/// # Errors
///
/// Returns [`DomainError`] (`InvalidInput`, `"METHOD_OVERRIDE_INVALID"`) if an override
/// token is supplied with a method outside `{PUT, PATCH, DELETE}`.
pub fn resolve_method_override(
    mode: MethodOverrideMode,
    incoming_method: &str,
    path_and_query: &str,
    headers: &BTreeMap<String, String>,
) -> Result<Option<MethodOverrideTarget>, DomainError> {
    if mode == MethodOverrideMode::Disabled || !incoming_method.eq_ignore_ascii_case("POST") {
        return Ok(None);
    }
    if let Some(raw) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-http-method-override"))
        .map(|(_, v)| v.as_str())
    {
        return MethodOverrideTarget::parse(raw).map(Some);
    }
    if mode == MethodOverrideMode::HeaderAndQuery
        && let Some((_, query)) = path_and_query.split_once('?')
    {
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && k == "_method"
            {
                return MethodOverrideTarget::parse(v).map(Some);
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::{MethodOverrideMode, MethodOverrideTarget, resolve_method_override};
    use std::collections::BTreeMap;

    #[test]
    fn enforces_post_only_and_strict_allowlist() {
        let mut headers = BTreeMap::new();
        headers.insert(String::from("x-http-method-override"), String::from("DELETE"));
        assert_eq!(
            resolve_method_override(MethodOverrideMode::HeaderOnly, "POST", "/items/1", &headers).expect("ok"),
            Some(MethodOverrideTarget::Delete)
        );
        assert_eq!(
            resolve_method_override(MethodOverrideMode::HeaderOnly, "GET", "/items/1", &headers).expect("ok"),
            None
        );
        headers.insert(String::from("x-http-method-override"), String::from("CONNECT"));
        assert!(resolve_method_override(MethodOverrideMode::HeaderOnly, "POST", "/items/1", &headers).is_err());
    }
}
