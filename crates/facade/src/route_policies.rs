//! Optional route policies assembled by the composition root.

use std::collections::BTreeMap;

use orion_security::CorsPolicy;

/// HTTPS enforcement policy for the public HTTP listener.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HttpsPolicy {
    /// Plain HTTP is accepted.
    #[default]
    Optional,
    /// Plain HTTP is redirected to HTTPS with `308`.
    Required,
}

/// Auth and WebSocket upgrade policies applied before ordinary dispatch.
#[derive(Debug, Default, Clone)]
#[non_exhaustive]
pub struct RoutePolicies {
    /// Authenticated router enforced before format dispatch.
    #[cfg(feature = "auth")]
    pub(crate) auth: Option<std::sync::Arc<orion_auth::AuthRouter>>,
    /// WebSocket upgrade gateway enforced before format dispatch.
    #[cfg(feature = "wss")]
    pub(crate) wss: Option<std::sync::Arc<crate::wss_gateway::WssGateway>>,
    /// HTTPS enforcement for the public listener.
    pub(crate) https_policy: HttpsPolicy,
    /// Trusted proxy CIDRs allowed to set `X-Forwarded-For` (empty = none trusted).
    pub(crate) trusted_proxies: Vec<String>,
}

/// Whether CSRF double-submit verification applies to a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum CsrfEnforcement {
    /// Verify double-submit tokens on mutating cookie-authenticated requests.
    #[default]
    Enforce,
    /// Skip CSRF verification (public webhooks, token-authenticated APIs).
    Disabled,
}

/// Per-route policy bundle resolved by longest-prefix match.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct RoutePolicy {
    /// CORS policy for this route (`None` = no CORS headers emitted).
    pub cors: Option<CorsPolicy>,
    /// CSRF enforcement for this route.
    pub csrf: CsrfEnforcement,
    /// Prebuilt `Content-Security-Policy` value (via `CspBuilder::build`).
    pub csp: Option<String>,
    /// Accepted credential kinds (`bearer`, `api_key`, `cookie`, `internal`); empty = any.
    pub auth_modes: Vec<String>,
    /// Per-route request body cap in bytes (overrides the pipeline default).
    pub max_bytes: Option<u64>,
    /// Per-route upstream timeout in milliseconds (overrides the pipeline default).
    pub timeout_ms: Option<u64>,
    /// Required feature flag; requests 404 when the pipeline lacks it.
    pub flag_gate: Option<String>,
    /// Maximum age in seconds for a dedicated MFA step-up token.
    pub mfa_step_up_max_age_secs: Option<u64>,
}

impl RoutePolicy {
    /// Creates a policy with fail-closed CSRF and no other restrictions.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the CORS policy for the route.
    #[must_use]
    pub fn with_cors(mut self, cors: CorsPolicy) -> Self {
        self.cors = Some(cors);
        self
    }

    /// Sets CSRF enforcement for the route.
    #[must_use]
    pub fn with_csrf(mut self, csrf: CsrfEnforcement) -> Self {
        self.csrf = csrf;
        self
    }

    /// Sets the prebuilt `Content-Security-Policy` header value.
    #[must_use]
    pub fn with_csp(mut self, csp: &str) -> Self {
        self.csp = Some(String::from(csp));
        self
    }

    /// Restricts the route to the given credential kinds.
    #[must_use]
    pub fn with_auth_modes(mut self, modes: &[&str]) -> Self {
        self.auth_modes = modes.iter().map(|mode| String::from(*mode)).collect();
        self
    }

    /// Overrides the request body cap for the route.
    #[must_use]
    pub fn with_max_bytes(mut self, max_bytes: u64) -> Self {
        self.max_bytes = Some(max_bytes);
        self
    }

    /// Overrides the upstream timeout for the route.
    #[must_use]
    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = Some(timeout_ms);
        self
    }

    /// Requires the named feature flag for the route.
    #[must_use]
    pub fn with_flag_gate(mut self, gate: &str) -> Self {
        self.flag_gate = Some(String::from(gate));
        self
    }

    /// Requires a fresh MFA step-up token for the route.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_facade::route_policies::RoutePolicy;
    ///
    /// let policy = RoutePolicy::new().with_mfa_step_up_max_age_secs(300);
    /// assert_eq!(policy.mfa_step_up_max_age_secs, Some(300));
    /// ```
    #[must_use]
    pub fn with_mfa_step_up_max_age_secs(mut self, max_age_secs: u64) -> Self {
        self.mfa_step_up_max_age_secs = Some(max_age_secs);
        self
    }
}

/// Route table mapping URL prefixes to named policy groups.
#[derive(Debug, Clone, Default)]
pub struct RouteTable {
    groups: BTreeMap<String, RoutePolicy>,
    routes: Vec<(String, String)>,
}

impl RouteTable {
    /// Creates an empty route table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a named policy group (`cors_group`, `csp_group`, ...).
    #[must_use]
    pub fn group(mut self, name: &str, policy: RoutePolicy) -> Self {
        self.groups.insert(String::from(name), policy);
        self
    }

    /// Binds a URL prefix to a registered group.
    #[must_use]
    pub fn route(mut self, prefix: &str, group: &str) -> Self {
        if !prefix.is_empty() {
            self.routes.push((String::from(prefix), String::from(group)));
        }
        self
    }

    /// Returns the longest matching `(prefix, policy)` for `canonical`, if any.
    #[must_use]
    pub fn policy_for<'a>(&'a self, canonical: &str) -> Option<(&'a str, &'a RoutePolicy)> {
        let mut best: Option<(&'a str, &'a RoutePolicy)> = None;
        for (prefix, group) in &self.routes {
            let hit = canonical == prefix
                || (canonical.starts_with(prefix.as_str())
                    && canonical[prefix.len()..].starts_with('/'));
            if !hit {
                continue;
            }
            let replace = best.is_none_or(|(current, _)| prefix.len() > current.len());
            if replace {
                if let Some(policy) = self.groups.get(group) {
                    best = Some((prefix.as_str(), policy));
                }
            }
        }
        best
    }
}
