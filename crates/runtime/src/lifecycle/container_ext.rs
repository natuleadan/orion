//! Strict duplicate checking, overrides, async deps, and eager boot for `ProviderCatalog`.

use std::any::{Any, TypeId};
use std::collections::BTreeSet;
use std::sync::Arc;

use orion_contracts::BoxFuture;

use crate::error::RuntimeError;

use super::{ProviderBuild, ProviderRecord, Scope, ProviderCatalog};

/// One read-only inventory row for a registered provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderInventoryEntry {
    /// Registered type name, or its debug identifier when unnamed.
    pub name: String,
    /// Lifetime scope label (`singleton`, `transient`, or `request`).
    pub scope: &'static str,
    /// Whether the registration resolves through the async path.
    pub async_provider: bool,
    /// Whether the provider is constructed eagerly at boot.
    pub eager: bool,
    /// Whether a singleton instance is already cached.
    pub cached: bool,
    /// Number of declared dependency type ids.
    pub dependency_count: usize,
}

impl ProviderCatalog {
    /// Returns a read-only inventory of every registered provider,
    /// sorted by scope label, then name.
    #[must_use]
    pub fn inventory(&self) -> Vec<ProviderInventoryEntry> {
        let mut out = Vec::new();
        let collect = |scope: &'static str, records: &std::collections::BTreeMap<TypeId, ProviderRecord>, async_provider: bool, out: &mut Vec<ProviderInventoryEntry>| {
            for (type_id, record) in records {
                out.push(ProviderInventoryEntry {
                    name: self.type_names.get(type_id).map_or_else(|| format!("{type_id:?}"), |name| String::from(*name)),
                    scope,
                    async_provider,
                    eager: record.eager,
                    cached: record.cached.is_some(),
                    dependency_count: record.deps.len(),
                });
            }
        };
        collect("singleton", &self.singletons, false, &mut out);
        collect("transient", &self.transients, false, &mut out);
        collect("request", &self.request_scoped, false, &mut out);
        collect("singleton", &self.async_singletons, true, &mut out);
        collect("transient", &self.async_transients, true, &mut out);
        collect("request", &self.async_request_scoped, true, &mut out);
        out.sort_by(|left, right| left.scope.cmp(right.scope).then_with(|| left.name.cmp(&right.name)).then_with(|| left.async_provider.cmp(&right.async_provider)));
        out
    }

    /// Registers a provider rejecting duplicate registrations with [`RuntimeError::ProviderAlreadyRegistered`].
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::ProviderAlreadyRegistered`] if `T` is already registered.
    pub fn try_register<T, F>(
        &mut self,
        scope: Scope,
        deps: Vec<TypeId>,
        factory: F,
    ) -> Result<(), RuntimeError>
    where
        T: Any + Send + Sync + 'static,
        F: Fn() -> T + Send + Sync + 'static,
    {
        let id = TypeId::of::<T>();
        if self.contains_provider(&id) {
            return Err(RuntimeError::ProviderAlreadyRegistered);
        }
        self.register::<T, F>(scope, deps, factory);
        Ok(())
    }

    /// Registers an eager singleton constructed and validated during [`Self::build_eager`].
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::ProviderAlreadyRegistered`] if `T` is already registered.
    pub fn register_eager<T, F>(&mut self, deps: Vec<TypeId>, factory: F) -> Result<(), RuntimeError>
    where
        T: Any + Send + Sync + 'static,
        F: Fn() -> T + Send + Sync + 'static,
    {
        let id = TypeId::of::<T>();
        if self.contains_provider(&id) {
            return Err(RuntimeError::ProviderAlreadyRegistered);
        }
        self.type_names.insert(id, core::any::type_name::<T>());
        self.insert_provider(
            Scope::Singleton,
            id,
            ProviderRecord {
                deps,
                build: ProviderBuild::Sync(Box::new(move || Arc::new(factory()))),
                cached: None,
                eager: true,
            },
        );
        Ok(())
    }

    /// Replaces an existing synchronous provider factory, clearing any cached singleton.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::ProviderNotFound`] when `T` has not been registered yet.
    pub fn replace_provider<T, F>(
        &mut self,
        scope: Scope,
        deps: Vec<TypeId>,
        factory: F,
    ) -> Result<(), RuntimeError>
    where
        T: Any + Send + Sync + 'static,
        F: Fn() -> T + Send + Sync + 'static,
    {
        let id = TypeId::of::<T>();
        if !self.contains_provider(&id) && !self.contains_async_provider(&id) {
            return Err(RuntimeError::ProviderNotFound);
        }
        self.insert_provider(
            scope,
            id,
            ProviderRecord {
                deps,
                build: ProviderBuild::Sync(Box::new(move || Arc::new(factory()))),
                cached: None,
                eager: false,
            },
        );
        Ok(())
    }

    /// Registers an async provider with explicit dependency `TypeId`s validated by scope analysis.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::ProviderAlreadyRegistered`] if `T` is already registered.
    pub fn register_async_with_deps<T, F>(
        &mut self,
        scope: Scope,
        deps: Vec<TypeId>,
        factory: F,
    ) -> Result<(), RuntimeError>
    where
        T: Any + Send + Sync + 'static,
        F: Fn() -> BoxFuture<'static, Result<T, RuntimeError>> + Send + Sync + 'static,
    {
        let id = TypeId::of::<T>();
        if self.contains_async_provider(&id) {
            return Err(RuntimeError::ProviderAlreadyRegistered);
        }
        self.register_async_in(scope, deps, factory);
        Ok(())
    }

    /// Resolves a `Singleton` or `Transient` provider strictly, failing explicitly on errors.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::ProviderNotFound`] if unregistered or
    /// [`RuntimeError::SingletonRequestCapture`] if registered as [`Scope::RequestScope`].
    pub fn resolve_strict<T: Any + Send + Sync + 'static>(&mut self) -> Result<Arc<T>, RuntimeError> {
        let id = TypeId::of::<T>();
        if self.request_scoped.contains_key(&id) {
            return Err(RuntimeError::SingletonRequestCapture);
        }
        let (scope, entry) = self.lookup_provider_mut(&id).ok_or(RuntimeError::ProviderNotFound)?;
        let raw = match scope {
            Scope::Singleton => {
                if let Some(ref cached) = entry.cached {
                    Arc::clone(cached)
                } else if let ProviderBuild::Sync(factory) = &entry.build {
                    let built = factory();
                    entry.cached = Some(Arc::clone(&built));
                    built
                } else {
                    return Err(RuntimeError::ProviderNotFound);
                }
            }
            Scope::Transient => match &entry.build {
                ProviderBuild::Sync(factory) => factory(),
                ProviderBuild::Async(_) => return Err(RuntimeError::ProviderNotFound),
            },
            Scope::RequestScope => return Err(RuntimeError::SingletonRequestCapture),
        };
        if scope == Scope::Singleton {
            self.publish_forward(id, &raw);
        }
        Arc::downcast::<T>(raw).map_err(|_err| RuntimeError::ProviderNotFound)
    }

    /// Validates that no `Singleton` depends on a `RequestScope` provider (sync or async).
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SingletonRequestCapture`] on invalid scope capture.
    pub fn validate_scopes(&self) -> Result<(), RuntimeError> {
        let captures_request = |entry: &ProviderRecord| {
            entry.deps.iter().any(|dep_id| self.request_scoped.contains_key(dep_id) || self.async_request_scoped.contains_key(dep_id))
        };
        for entry in self.singletons.values().chain(self.async_singletons.values()) {
            if captures_request(entry) {
                return Err(RuntimeError::SingletonRequestCapture);
            }
        }
        Ok(())
    }

    /// Validates scopes and dependency cycles, then eagerly builds uncached eager singletons.
    ///
    /// Returns the number of eager singletons constructed during this call.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SingletonRequestCapture`] on illegal scope capture or
    /// [`RuntimeError::DiCycleDetected`] on dependency cycles.
    pub fn build_eager(&mut self) -> Result<usize, RuntimeError> {
        self.validate_scopes()?;
        let ids: Vec<TypeId> = self.provider_ids();
        let mut temp = BTreeSet::new();
        let mut perm = BTreeSet::new();
        let mut order = Vec::new();
        for id in ids {
            self.visit_provider(id, &mut temp, &mut perm, &mut order)?;
        }
        let mut constructed = 0_usize;
        for id in order {
            let built_opt = match self.singletons.get_mut(&id) {
                Some(entry) if entry.eager && entry.cached.is_none() => {
                    let ProviderBuild::Sync(factory) = &entry.build else { return Err(RuntimeError::ProviderNotFound) };
                    let built = factory();
                    entry.cached = Some(Arc::clone(&built));
                    Some(built)
                }
                _ => None,
            };
            if let Some(built) = built_opt {
                self.publish_forward(id, &built);
                constructed += 1;
            }
        }
        Ok(constructed)
    }

    fn visit_provider(
        &self,
        id: TypeId,
        temp: &mut BTreeSet<TypeId>,
        perm: &mut BTreeSet<TypeId>,
        order: &mut Vec<TypeId>,
    ) -> Result<(), RuntimeError> {
        if perm.contains(&id) {
            return Ok(());
        }
        if !temp.insert(id) {
            return Err(RuntimeError::DiCycleDetected);
        }
        if let Some((_, entry)) = self.lookup_provider(&id) {
            for &dep in &entry.deps {
                self.visit_provider(dep, temp, perm, order)?;
            }
        }
        temp.remove(&id);
        perm.insert(id);
        order.push(id);
        Ok(())
    }
}

#[cfg(test)]
mod inventory_tests {
    use std::any::TypeId;

    use super::super::ProviderCatalog;

    #[test]
    fn inventory_lists_registered_providers_by_scope() {
        let mut catalog = ProviderCatalog::default();
        catalog.register_singleton::<String, _>(vec![TypeId::of::<u32>()], || String::from("seed"));
        catalog.register_transient::<u32, _>(vec![], || 7_u32);
        let inventory = catalog.inventory();
        let singleton = inventory.iter().find(|entry| entry.name.ends_with("alloc::string::String")).expect("singleton listed");
        assert_eq!(singleton.scope, "singleton");
        assert!(!singleton.async_provider);
        assert!(!singleton.cached);
        assert_eq!(singleton.dependency_count, 1);
        let transient = inventory.iter().find(|entry| entry.scope == "transient").expect("transient listed");
        assert_eq!(transient.dependency_count, 0);
        assert!(inventory.windows(2).all(|pair| (pair[0].scope, &pair[0].name) <= (pair[1].scope, &pair[1].name)), "sorted by scope then name");
    }
}
