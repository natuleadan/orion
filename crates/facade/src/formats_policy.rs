//! Opt-in REST format negotiation and version policy for [`crate::AppBuilder`].

use std::collections::BTreeMap;

use orion_transport_rest::ApiVersion;

/// Controls whether built-in format demonstration endpoints short-circuit before handlers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum BuiltinFormats {
    /// Forward `multipart/form-data`, `POST` SSE, and `/assets/*` to application handlers (default).
    #[default]
    Disabled,
    /// Enable the built-in format echo/spool handlers before application dispatch.
    Enabled,
}

/// Configurable API version, media-type negotiation, and built-in format posture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormatsPolicy {
    supported_versions: Vec<ApiVersion>,
    deprecated_versions: BTreeMap<ApiVersion, u64>,
    accepted_media_types: Vec<String>,
    builtin_endpoints: BuiltinFormats,
}

impl Default for FormatsPolicy {
    fn default() -> Self {
        Self::permissive()
    }
}

impl FormatsPolicy {
    /// Creates the default permissive policy (any valid API version, open `Accept`, built-in stubs disabled).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a policy allowing any API version, any `Accept` media type, and no built-in stubs.
    #[must_use]
    pub fn permissive() -> Self {
        Self {
            supported_versions: Vec::new(),
            deprecated_versions: BTreeMap::new(),
            accepted_media_types: Vec::new(),
            builtin_endpoints: BuiltinFormats::Disabled,
        }
    }

    /// Sample `v2`/`v3` fixture policy backing direct `dispatch_formats` calls; its supported versions are enforced for those callers.
    pub(crate) fn sample_fixture_policy() -> Self {
        Self {
            supported_versions: vec![ApiVersion::new(2), ApiVersion::new(3)],
            deprecated_versions: BTreeMap::from([(ApiVersion::new(2), 1_900_000_000)]),
            accepted_media_types: vec![
                String::from("application/json"),
                String::from("text/event-stream"),
            ],
            builtin_endpoints: BuiltinFormats::Enabled,
        }
    }

    /// Replaces the allowed API version numbers (empty accepts any valid version).
    #[must_use]
    pub fn with_supported_versions(mut self, versions: &[u16]) -> Self {
        self.supported_versions = versions.iter().copied().map(ApiVersion::new).collect();
        self.deprecated_versions
            .retain(|ver, _| self.supported_versions.is_empty() || self.supported_versions.contains(ver));
        self
    }

    /// Marks `version` as deprecated with the given Unix `sunset_unix_secs` timestamp.
    #[must_use]
    pub fn with_deprecated_version(mut self, version: u16, sunset_unix_secs: u64) -> Self {
        self.deprecated_versions
            .insert(ApiVersion::new(version), sunset_unix_secs);
        self
    }

    /// Clears all configured version deprecations.
    #[must_use]
    pub fn without_deprecations(mut self) -> Self {
        self.deprecated_versions.clear();
        self
    }

    /// Restricts `Accept` negotiation to `media_types` (empty allows any media type).
    #[must_use]
    pub fn with_accepted_media_types(mut self, media_types: &[&str]) -> Self {
        self.accepted_media_types = media_types.iter().map(|s| String::from(*s)).collect();
        self
    }

    /// Configures whether built-in multipart/POST-SSE/asset endpoints short-circuit before handlers.
    #[must_use]
    pub const fn with_builtin_endpoints(mut self, mode: BuiltinFormats) -> Self {
        self.builtin_endpoints = mode;
        self
    }

    /// Returns the allowed API versions (empty means any valid version is accepted).
    #[must_use]
    pub fn supported_versions(&self) -> &[ApiVersion] {
        &self.supported_versions
    }

    /// Returns deprecated API versions mapped to their Unix sunset timestamp.
    #[must_use]
    pub const fn deprecated_versions(&self) -> &BTreeMap<ApiVersion, u64> {
        &self.deprecated_versions
    }

    /// Returns allowed `Accept` media types (empty means no pre-handler restriction).
    #[must_use]
    pub fn accepted_media_types(&self) -> &[String] {
        &self.accepted_media_types
    }

    /// Returns whether built-in format endpoints are enabled.
    #[must_use]
    pub const fn builtin_endpoints(&self) -> BuiltinFormats {
        self.builtin_endpoints
    }
}

#[cfg(feature = "resilience")]
impl crate::builder::AppBuilder {
    /// Configures API version, media-type negotiation, and built-in format behavior.
    #[must_use]
    pub fn with_formats_policy(mut self, policy: FormatsPolicy) -> Self {
        self.formats_policy = policy;
        self
    }
}
