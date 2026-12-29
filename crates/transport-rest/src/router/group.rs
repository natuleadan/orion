//! Nested group registrar for [`super::Router`].

use std::collections::BTreeMap;
use std::sync::Arc;

use super::Router;
use super::index::RouteIndex;
use super::pattern::{self, ConstraintPredicate, Segment};
use super::RoutePolicy;

/// Always-concatenating join for registrars (unlike the historical
/// idempotent prefix join used by `register_group`).
pub(super) fn join_always(prefix: &str, pattern: &str) -> String {
    let left = prefix.trim_matches('/');
    let right = pattern.trim_start_matches('/');
    match (left.is_empty(), right.is_empty()) {
        (true, _) => String::from(pattern),
        (_, true) => format!("/{left}"),
        (false, false) => format!("/{left}/{right}"),
    }
}

/// Nested group registrar: registers routes under an accumulated prefix with a shared [`RoutePolicy`].
pub struct GroupRegistrar<'a, H> {
    pub(super) router: &'a mut Router<H>,
    pub(super) prefix: String,
    pub(super) policy: RoutePolicy,
}

impl<'a, H: Clone> GroupRegistrar<'a, H> {
    /// Registers `handler` for `(method, pattern)` under this group's prefix.
    pub fn add_route(&mut self, method: &str, pattern: &str, handler: H) {
        let joined = join_always(&self.prefix, pattern);
        self.router.add_route_with_policy(method, &joined, handler, self.policy.clone());
    }

    /// Registers a named route under this group's prefix.
    pub fn add_route_named(&mut self, method: &str, pattern: &str, name: &str, handler: H) {
        let joined = join_always(&self.prefix, pattern);
        self.router.add_route_named_with_policy(method, &joined, name, handler, self.policy.clone());
    }

    /// Opens a nested registrar under an additional `prefix`.
    #[must_use]
    pub fn group(&mut self, prefix: &str, policy: RoutePolicy) -> GroupRegistrar<'_, H> {
        GroupRegistrar {
            router: &mut *self.router,
            prefix: join_always(&self.prefix, prefix),
            policy,
        }
    }

    /// Consumes the registrar, returning the underlying router.
    #[must_use]
    pub fn finish(self) -> &'a mut Router<H> {
        self.router
    }
}


impl<H> core::fmt::Debug for GroupRegistrar<'_, H> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("GroupRegistrar")
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

impl<H> super::Router<H> {
    /// Returns whether ASCII case-insensitive matching is enabled.
    #[must_use]
    pub const fn case_insensitive(&self) -> bool {
        self.case_insensitive
    }


    /// Inherits the constraint table and case-insensitivity
    /// from `other` (snapshot at call time; later registrations
    /// on `other` do not propagate).
    pub fn inherit_configuration_from(&mut self, other: &Self) {
        self.constraints = std::sync::Arc::clone(&other.constraints);
        if other.case_insensitive {
            self.enable_case_insensitive();
        }
    }

    /// Returns whether the named constraint is known to this router.
    #[must_use]
    pub fn has_constraint(&self, name: &str) -> bool {
        pattern::constraint_known(name, &self.constraints)
    }

    /// Registers (or replaces) a named constraint predicate usable as
    /// `:param{name}` in patterns. Registered predicates win over
    /// built-ins. Register before routes that reference the name;
    /// predicates are looked up at match time, so replacing one
    /// affects routes already registered with that name.
    pub fn register_constraint<F>(&mut self, name: &str, predicate: F)
    where
        F: Fn(&str) -> bool + Send + Sync + 'static,
    {
        Arc::make_mut(&mut self.constraints).insert(String::from(name), pattern::ConstraintPredicate::simple(predicate));
    }

    /// Registers (or replaces) an argument-aware constraint usable
    /// as `:param<name(arg1,arg2)>`; arguments are parsed when a
    /// route using the constraint is registered.
    pub fn register_constraint_with_args<F>(&mut self, name: &str, predicate: F)
    where
        F: Fn(&str, &[String]) -> bool + Send + Sync + 'static,
    {
        Arc::make_mut(&mut self.constraints).insert(String::from(name), pattern::ConstraintPredicate::with_args(predicate));
    }

    fn rebuild_index(&mut self) {
        self.index = RouteIndex::default();
        for idx in 0..self.routes.len() {
            let method = self.routes[idx].method.clone();
            let first_exact = match self.routes[idx].segments.first() {
                Some(Segment::Exact(lit)) if lit.is_ascii() && !lit.contains('%') => {
                    Some(if self.case_insensitive { lit.to_ascii_lowercase() } else { lit.clone() })
                }
                _ => None,
            };
            self.index.insert(idx, &method, first_exact.as_deref());
            if let Some(mut key) = super::index::exact_static_key(&self.routes[idx].segments) {
                if self.case_insensitive { key.make_ascii_lowercase(); }
                self.index.insert_static_exact(idx, &method, key);
            }
        }
    }

    /// Enables ASCII case-insensitive literal matching. Call before registering routes.
    #[must_use]
    pub fn with_case_insensitive(mut self) -> Self {
        self.case_insensitive = true;
        self
    }

    /// Switches literal segment matching to ASCII case-insensitive compare
    /// and rebuilds the first-segment index to match.
    pub fn enable_case_insensitive(&mut self) {
        self.case_insensitive = true;
        self.rebuild_index();
    }

    /// Restores case-sensitive literal matching and rebuilds the index.
    pub fn disable_case_insensitive(&mut self) {
        self.case_insensitive = false;
        self.rebuild_index();
    }

    /// Builds the URL for a named route by substituting `params` into its pattern.
    ///
    /// Optional segments without a supplied value are omitted; a missing
    /// required value yields `None`.
    #[must_use]
    pub fn url_for(&self, name: &str, params: &BTreeMap<String, String>) -> Option<String> {
        let entry = self.routes.iter().find(|entry| entry.name.as_deref() == Some(name))?;
        super::url_build::build_route_url(&entry.pattern, params)
    }

}

impl ConstraintPredicate {
    /// Value-only predicate from `predicate`.
    pub fn simple<F>(predicate: F) -> Self
    where
        F: Fn(&str) -> bool + Send + Sync + 'static,
    {
        Self::Simple(Arc::new(predicate))
    }

    /// Argument-aware predicate from `predicate`.
    pub fn with_args<F>(predicate: F) -> Self
    where
        F: Fn(&str, &[String]) -> bool + Send + Sync + 'static,
    {
        Self::WithArgs(Arc::new(predicate))
    }
}
