//! `RouteTable` registration and lookup methods.

use super::{RouteInventoryEntry, RoutePolicy, RouteTable};

impl RouteTable {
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

    /// Binds a URL prefix to an ad-hoc policy (single-route group).
    ///
    /// Several prefixes may share one policy by registering a named
    /// [`Self::group`] and binding each prefix with [`Self::route`].
    #[must_use]
    pub fn route_with_policy(mut self, prefix: &str, policy: RoutePolicy) -> Self {
        let name = format!("route:{prefix}#{}", self.routes.len());
        self.groups.insert(name.clone(), policy);
        self.route(prefix, &name)
    }

    /// Returns every registered `(prefix, group)` binding in registration order.
    #[must_use]
    pub fn routes(&self) -> &[(String, String)] {
        &self.routes
    }

    /// Returns the registered group names in sorted order.
    #[must_use]
    pub fn group_names(&self) -> Vec<&str> {
        self.groups.keys().map(String::as_str).collect()
    }

    /// Returns the full route inventory as structured entries.
    #[must_use]
    pub fn inventory(&self) -> Vec<RouteInventoryEntry> {
        self.routes
            .iter()
            .map(|(prefix, group)| RouteInventoryEntry {
                prefix: prefix.clone(),
                group: group.clone(),
            })
            .collect()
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
            if replace && let Some(policy) = self.groups.get(group) {
                best = Some((prefix.as_str(), policy));
            }
        }
        best
    
}
}

impl super::RoutePolicy {
    /// Sets the named guards required by this route, in order.
    ///
    /// Guards declared on a group policy are inherited by every route
    /// bound to that group; there is no separate route-over-group
    /// composition.
    #[must_use]
    pub const fn with_guards(mut self, guards: &'static [&'static str]) -> Self {
        self.guards = guards;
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
    /// use orion_server::route_policies::RoutePolicy;
    ///
    /// let policy = RoutePolicy::new().with_mfa_step_up_max_age_secs(300);
    /// assert_eq!(policy.mfa_step_up_max_age_secs, Some(300));
    /// ```
    #[must_use]
    pub fn with_mfa_step_up_max_age_secs(mut self, max_age_secs: u64) -> Self {
        self.mfa_step_up_max_age_secs = Some(max_age_secs);
        self
    }

    /// Enables the opt-in `307` trailing-slash redirect for this route.
    #[must_use]
    pub fn with_trailing_slash_redirect(mut self) -> Self { self.trailing_slash_redirect = true; self }

    /// Opts this route's CSP into a per-request script nonce when the pipeline carries entropy.
    #[must_use]
    pub const fn with_csp_nonce(mut self) -> Self { self.csp_nonce = true; self }

    /// Attaches a route-scoped error recoverer consulted before global recoverers.
    #[cfg(feature = "resilience")]
    #[must_use]
    pub fn with_error_recoverer(mut self, recoverer: std::sync::Arc<dyn crate::interceptor::ErrorRecoverer>) -> Self {
        self.error_recoverer = Some(crate::route_recovery::RouteRecoverer::new(recoverer));
        self
    }

    /// Requires requests for this route to resolve `version` (header, media type or path).
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_server::route_policies::RoutePolicy;
    /// use orion_transport_rest::ApiVersion;
    ///
    /// let policy = RoutePolicy::new().with_required_version(ApiVersion::new(2));
    /// assert_eq!(policy.required_version, Some(ApiVersion::new(2)));
    /// ```
    #[cfg(feature = "rest")]
    #[must_use]
    pub const fn with_required_version(mut self, version: orion_transport_rest::ApiVersion) -> Self {
        self.required_version = Some(version);
        self
    }

    /// Queues one `Link` value toward this route's `103 Early Hints`.
    #[must_use]
    pub fn with_early_hint(mut self, hint: impl Into<String>) -> Self {
        self.early_hints.push(hint.into());
        self
    }

    /// Replaces this route's queued early hints.
    #[must_use]
    pub fn with_early_hints(mut self, hints: &[&str]) -> Self {
        self.early_hints = hints.iter().map(|hint| String::from(*hint)).collect();
        self
    }
}
