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
            if replace {
                if let Some(policy) = self.groups.get(group) {
                    best = Some((prefix.as_str(), policy));
                }
            }
        }
        best
    
}
}
