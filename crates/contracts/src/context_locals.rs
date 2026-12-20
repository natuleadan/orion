//! Per-request locals and deadline extensions for [`super::CallContext`].

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;

use super::CallContext;

static EMPTY_LOCALS: BTreeMap<String, String> = BTreeMap::new();

impl core::fmt::Debug for CallContext {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("CallContext")
            .field("tenant", &self.tenant)
            .field("correlation_id", &self.correlation_id)
            .field("consistency", &self.consistency)
            .field("role", &self.role)
            .field("authenticated_subject", &self.authenticated_subject)
            .field("authenticated_roles", &self.authenticated_roles)
            .field("peer_credentials", &self.peer_credentials)
            .field("locals", &self.locals.as_ref().map(|map| map.len()))
            .field("typed_extensions", &self.typed_extensions.as_ref().map(|map| map.len()))
            .field("deadline_at_ms", &self.deadline_at_ms)
            .field("extension_state", &self.extension_state.is_some())
            .finish_non_exhaustive()
    }
}

impl CallContext {
    /// Returns the locals map, or an empty map when none were attached.
    #[must_use]
    pub fn locals(&self) -> &BTreeMap<String, String> {
        self.locals.as_deref().unwrap_or(&EMPTY_LOCALS)
    }

    /// Returns one local value by key.
    #[must_use]
    pub fn local(&self, key: &str) -> Option<&str> {
        self.locals.as_deref().and_then(|map| map.get(key)).map(String::as_str)
    }

    /// Returns a copy of this context with `key` set in its locals.
    ///
    /// Locals are an immutable snapshot: deriving a context copies the map
    /// (copy-on-write), so earlier contexts never observe later writes.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_contracts::{CallContext, CancellationToken, CorrelationId, ProjectionRole, ReadConsistency, TenantScope, Uuid};
    ///
    /// let ctx = CallContext::new(
    ///     TenantScope::Global,
    ///     CorrelationId::new(Uuid::from_bytes([1; 16])),
    ///     CancellationToken::new(),
    ///     ReadConsistency::Primary,
    ///     ProjectionRole::Public,
    /// )
    /// .with_local("request-tag", "blue");
    /// assert_eq!(ctx.local("request-tag"), Some("blue"));
    /// assert_eq!(ctx.local("missing"), None);
    /// ```
    #[must_use]
    pub fn with_local(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        let map = Arc::make_mut(self.locals.get_or_insert_with(|| Arc::new(BTreeMap::new())));
        map.insert(key.into(), value.into());
        self
    }

    /// Returns a copy of this context with `key` removed from its locals.
    #[must_use]
    pub fn without_local(mut self, key: &str) -> Self {
        if let Some(map) = self.locals.as_mut() {
            Arc::make_mut(map).remove(key);
        }
        self
    }

    /// Returns a copy of this context carrying the given locals map.
    #[must_use]
    pub fn with_locals(mut self, locals: BTreeMap<String, String>) -> Self {
        self.locals = Some(Arc::new(locals));
        self
    }

    /// Returns the caller-supplied deadline (wall-clock epoch milliseconds).
    #[must_use]
    pub const fn deadline_at_ms(&self) -> Option<u64> {
        self.deadline_at_ms
    }

    /// Attaches an erased host-owned state object (for example the
    /// embedding framework's application state bag), replacing any prior one.
    #[must_use]
    pub fn with_extension_state(mut self, state: alloc::sync::Arc<dyn core::any::Any + Send + Sync>) -> Self {
        self.extension_state = Some(state);
        self
    }

    /// Returns the attached extension state downcast to `Arc<T>`, when present and of type `T`.
    #[must_use]
    pub fn extension_state<T>(&self) -> Option<alloc::sync::Arc<T>>
    where
        T: core::any::Any + Send + Sync,
    {
        self.extension_state.as_ref().and_then(|state| Arc::clone(state).downcast::<T>().ok())
    }

    /// Returns a copy of this context carrying the typed extension
    /// `value`, keyed by its concrete type (one entry per type).
    ///
    /// This is the typed counterpart of the string locals: values
    /// that are not strings keep their type instead of being flattened
    /// through [`CallContext::with_local`], while `locals()` /
    /// `local()` remain the string views for text data. The snapshot
    /// is copy-on-write like the locals map.
    #[must_use]
    pub fn with_extension<T>(mut self, value: T) -> Self
    where
        T: core::any::Any + Send + Sync,
    {
        let map = Arc::make_mut(self.typed_extensions.get_or_insert_with(|| Arc::new(BTreeMap::new())));
        let erased: Arc<dyn core::any::Any + Send + Sync> = Arc::new(value);
        map.insert(core::any::TypeId::of::<T>(), erased);
        self
    }

    /// Returns the typed extension stored under `T`, when present.
    #[must_use]
    pub fn extension<T>(&self) -> Option<Arc<T>>
    where
        T: core::any::Any + Send + Sync,
    {
        self.typed_extensions
            .as_ref()
            .and_then(|map| map.get(&core::any::TypeId::of::<T>()))
            .and_then(|value| Arc::clone(value).downcast::<T>().ok())
    }

    /// Returns a copy of this context carrying `deadline_at_ms`.
    #[must_use]
    pub const fn with_deadline_at_ms(mut self, deadline_at_ms: u64) -> Self {
        self.deadline_at_ms = Some(deadline_at_ms);
        self
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::String;

    use super::super::{CallContext, CancellationToken, CorrelationId, ProjectionRole, ReadConsistency, TenantScope, Uuid};

    fn context() -> CallContext {
        CallContext::new(
            TenantScope::Global,
            CorrelationId::new(Uuid::from_bytes([9; 16])),
            CancellationToken::new(),
            ReadConsistency::Primary,
            ProjectionRole::Public,
        )
    }

    #[test]
    fn locals_snapshot_is_copy_on_write() {
        let base = context();
        assert!(base.locals().is_empty());
        let one = base.clone().with_local("k", "v1");
        let two = one.clone().with_local("k", "v2").with_local("other", "x");
        assert_eq!(base.local("k"), None, "base untouched");
        assert_eq!(one.local("k"), Some("v1"), "earlier snapshot untouched");
        assert_eq!(two.local("k"), Some("v2"));
        assert_eq!(two.local("other"), Some("x"));
        let removed = two.without_local("k");
        assert_eq!(removed.local("k"), None);
        assert_eq!(removed.local("other"), Some("x"));
    }

    #[test]
    fn typed_extensions_are_keyed_by_type_and_snapshot() {
        let base = context();
        assert!(base.extension::<u32>().is_none());
        let one = base.clone().with_extension(7u32).with_extension(String::from("tag"));
        assert_eq!(one.extension::<u32>().map(|value| *value), Some(7));
        assert_eq!(one.extension::<String>().map(|value| String::from(value.as_str())), Some(String::from("tag")));
        assert!(base.extension::<u32>().is_none(), "earlier snapshot untouched");
        let two = one.clone().with_extension(9u32);
        assert_eq!(two.extension::<u32>().map(|value| *value), Some(9), "same type replaces");
        assert_eq!(one.extension::<u32>().map(|value| *value), Some(7));
    }

    #[test]
    fn deadline_roundtrips() {
        let ctx = context().with_deadline_at_ms(1_700_000_000_000);
        assert_eq!(ctx.deadline_at_ms(), Some(1_700_000_000_000));
        assert_eq!(context().deadline_at_ms(), None);
    }
}
