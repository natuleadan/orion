//! In-memory relationship-based authorization with bounded transitive closure.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use crate::error::AccessFailure;
use crate::session::RelationAuthzPort;

/// Maximum depth explored when following declared parent relationships.
pub const MAX_DEPTH: usize = 8;

/// In-memory implementation of [`RelationAuthzPort`].
///
/// # Examples
///
/// ```
/// use orion_auth::{InMemoryRelationAuthz, RelationAuthzPort};
///
/// let mut authz = InMemoryRelationAuthz::new();
/// authz.add_relation("alice", "reader", "doc-1");
/// assert!(authz.check_relation("alice", "reader", "doc-1").is_ok());
/// ```
#[derive(Debug, Clone)]
pub struct InMemoryRelationAuthz {
    relations: BTreeMap<(String, String), BTreeSet<String>>,
    parents: BTreeMap<String, String>,
    max_depth: usize,
}

impl Default for InMemoryRelationAuthz {
    fn default() -> Self {
        Self { relations: BTreeMap::new(), parents: BTreeMap::new(), max_depth: MAX_DEPTH }
    }
}

impl InMemoryRelationAuthz {
    /// Creates an empty authorization graph.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_auth::InMemoryRelationAuthz;
    ///
    /// let authz = InMemoryRelationAuthz::new();
    /// assert!(authz.list_objects("alice", "reader").is_empty());
    /// ```
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the maximum relation-walk depth (default `MAX_DEPTH`).
    #[must_use]
    pub fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.max_depth = max_depth;
        self
    }

    /// Declares that `subject` holds `relation` on `object`.
    pub fn add_relation(&mut self, subject: &str, relation: &str, object: &str) {
        self.relations
            .entry((String::from(subject), String::from(relation)))
            .or_default()
            .insert(String::from(object));
    }

    /// Declares `parent` as an ancestor of `subject` for relation inheritance.
    pub fn add_parent(&mut self, subject: &str, parent: &str) {
        self.parents
            .insert(String::from(subject), String::from(parent));
    }

    /// Checks a batch of relations for the same subject and object.
    #[must_use]
    pub fn batch_check(
        &self,
        subject: &str,
        relations: &[&str],
        object: &str,
    ) -> Vec<Result<(), AccessFailure>> {
        relations
            .iter()
            .map(|relation| self.check_relation(subject, relation, object))
            .collect()
    }

    /// Lists the objects on which `subject` holds `relation`.
    #[must_use]
    pub fn list_objects(&self, subject: &str, relation: &str) -> Vec<String> {
        let mut names = Vec::new();
        let mut current = Some(subject);
        let mut visited = BTreeSet::new();
        for _ in 0..self.max_depth {
            let Some(name) = current else {
                break;
            };
            if !visited.insert(String::from(name)) {
                break;
            }
            if let Some(objects) = self.relations.get(&(String::from(name), String::from(relation))) {
                names.extend(objects.iter().cloned());
            }
            current = self.parents.get(name).map(String::as_str);
        }
        names.sort_unstable();
        names.dedup();
        names
    }
}

impl RelationAuthzPort for InMemoryRelationAuthz {
    fn check_relation(&self, subject: &str, relation: &str, object: &str) -> Result<(), AccessFailure> {
        let mut current = Some(subject);
        let mut visited = BTreeSet::new();
        for _ in 0..self.max_depth {
            let Some(name) = current else {
                break;
            };
            if !visited.insert(String::from(name)) {
                return Err(AccessFailure::RoleCycleDetected);
            }
            if self
                .relations
                .get(&(String::from(name), String::from(relation)))
                .is_some_and(|objects| objects.contains(object))
            {
                return Ok(());
            }
            current = self.parents.get(name).map(String::as_str);
        }
        Err(AccessFailure::NotFound)
    }
}

