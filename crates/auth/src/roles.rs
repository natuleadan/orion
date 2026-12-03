//! Role hierarchy with cycle detection, wildcard matching, and expirable grants.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use crate::error::AccessFailure;

/// Role hierarchy with cycle detection, wildcard permission matching, and expirable/pending grants.
#[derive(Debug, Clone, Default)]
pub struct RoleHierarchy {
    edges: BTreeMap<String, Vec<String>>,
    grants: BTreeMap<String, Vec<String>>,
    pending_roles: BTreeMap<String, u64>,
    expiring_roles: BTreeMap<String, u64>,
}
impl RoleHierarchy {
 /// Creates an empty [`RoleHierarchy`].
    pub const fn new() -> Self {
        Self {
            edges: BTreeMap::new(),
            grants: BTreeMap::new(),
            pending_roles: BTreeMap::new(),
            expiring_roles: BTreeMap::new(),
        }
    }
 /// Adds an inheritance edge (`role` inherits `parent`), rejecting cycles.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure::RoleCycleDetected`] if the edge introduces a cycle.
    pub fn add_inheritance(&mut self, role: &str, parent: &str) -> Result<(), AccessFailure> {
        if role == parent || self.reachable(parent, role) {
            return Err(AccessFailure::RoleCycleDetected);
        }
        self.edges
            .entry(String::from(role))
            .or_default()
            .push(String::from(parent));
        Ok(())
    }
 /// Grants a permission pattern (e.g. `"orders:*"`) to `role`.
    pub fn grant(&mut self, role: &str, permission: &str) {
        self.grants
            .entry(String::from(role))
            .or_default()
            .push(String::from(permission));
    }
 /// Marks `role` as pending until `active_from_secs`.
    pub fn set_pending_until(&mut self, role: &str, active_from_secs: u64) {
        self.pending_roles.insert(String::from(role), active_from_secs);
    }
 /// Marks `role` as expiring at `expires_at_secs`.
    pub fn set_expires_at(&mut self, role: &str, expires_at_secs: u64) {
        self.expiring_roles.insert(String::from(role), expires_at_secs);
    }
 /// Checks whether `role` grants `required` permission at `now_secs`.
    pub fn is_allowed(&self, role: &str, required: &str, now_secs: u64) -> bool {
        let mut stack = alloc::vec![String::from(role)];
        let mut visited = BTreeSet::new();
        while let Some(cur) = stack.pop() {
            if !visited.insert(cur.clone()) {
                continue;
            }
            if let Some(&from) = self.pending_roles.get(&cur)
                && now_secs < from
            {
                continue;
            }
            if let Some(&exp) = self.expiring_roles.get(&cur)
                && now_secs >= exp
            {
                continue;
            }
            if let Some(perms) = self.grants.get(&cur)
                && perms.iter().any(|p| wildcard_match(p, required))
            {
                return true;
            }
            if let Some(parents) = self.edges.get(&cur) {
                for p in parents {
                    stack.push(p.clone());
                }
            }
        }
        false
    }
    fn reachable(&self, start: &str, target: &str) -> bool {
        let mut stack = alloc::vec![String::from(start)];
        let mut visited = BTreeSet::new();
        while let Some(cur) = stack.pop() {
            if cur == target {
                return true;
            }
            if !visited.insert(cur.clone()) {
                continue;
            }
            if let Some(parents) = self.edges.get(&cur) {
                for p in parents {
                    stack.push(p.clone());
                }
            }
        }
        false
    }
}
fn wildcard_match(pattern: &str, required: &str) -> bool {
    if pattern == "*" || pattern == required {
        return true;
    }
    let Some(prefix) = pattern.strip_suffix('*') else {
        return false;
    };
    if prefix.is_empty() || !required.starts_with(prefix) {
        return false;
    }
    // Segment boundary: `orders:*` covers `orders:read` but never
    // `orders_admin:read`; mid-segment prefixes stay atomic.
    prefix.ends_with(':') || required[prefix.len()..].starts_with(':')
}
