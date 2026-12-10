//! Consumer-shaped external authorization adapter over the core port.
//!
//! The adapter is ordinary consumer code: it wraps a sovereign
//! in-memory graph, namespaces objects per tenant, and implements
//! the core port without modifying `orion-auth`.

use orion_auth::{AccessFailure, InMemoryRelationAuthz, RelationAuthzPort};

struct NamespacedAuthz {
    inner: InMemoryRelationAuthz,
    namespace: String,
}

impl NamespacedAuthz {
    fn namespaced(&self, object: &str) -> String {
        format!("{}:{object}", self.namespace)
    }
}

impl RelationAuthzPort for NamespacedAuthz {
    fn check_relation(
        &self,
        subject: &str,
        relation: &str,
        object: &str,
    ) -> Result<(), AccessFailure> {
        self.inner.check_relation(subject, relation, &self.namespaced(object))
    }
}

#[test]
fn consumer_adapter_governs_roles_without_core_changes() {
    let mut inner = InMemoryRelationAuthz::new();
    inner.add_relation("alice", "reader", "tenant-a:doc-1");
    inner.add_relation("alice", "reader", "tenant-b:doc-1");
    // Exists only under tenant-a: a namespace-confused adapter that
    // hardcoded the tenant-a prefix would wrongly resolve it below.
    inner.add_relation("alice", "reader", "tenant-a:doc-2");

    let tenant_a = NamespacedAuthz { inner: inner.clone(), namespace: String::from("tenant-a") };
    assert!(
        tenant_a.check_relation("alice", "reader", "doc-1").is_ok(),
        "own-namespace object resolves"
    );
    assert!(
        tenant_a.check_relation("alice", "reader", "doc-2").is_ok(),
        "tenant-a-only object resolves via tenant-a adapter"
    );
    assert_eq!(
        tenant_a.check_relation("alice", "reader", "doc-3"),
        Err(AccessFailure::NotFound),
        "unknown object denied as anti-oracle NotFound"
    );
    assert_eq!(
        tenant_a.check_relation("bob", "reader", "doc-1"),
        Err(AccessFailure::NotFound),
        "unrelated subject denied as anti-oracle NotFound"
    );
    assert_eq!(
        tenant_a.check_relation("alice", "reader", "tenant-b:doc-1"),
        Err(AccessFailure::NotFound),
        "foreign-namespace object name cannot be injected through the adapter"
    );

    // The other tenant's namespace resolves only its own objects:
    // a bare object name never crosses into a foreign namespace.
    let tenant_b = NamespacedAuthz { inner, namespace: String::from("tenant-b") };
    assert!(
        tenant_b.check_relation("alice", "reader", "doc-1").is_ok(),
        "tenant-b object resolves via tenant-b adapter"
    );
    assert_eq!(
        tenant_b.check_relation("alice", "reader", "doc-2"),
        Err(AccessFailure::NotFound),
        "tenant-a-only object denied via tenant-b adapter"
    );
    assert_eq!(
        tenant_b.check_relation("alice", "writer", "doc-1"),
        Err(AccessFailure::NotFound),
        "wrong relation denied as anti-oracle NotFound"
    );
}
