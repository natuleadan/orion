//! Strict duplicate checking, overrides, async deps, and eager boot for `ProviderCatalog`.

use std::any::{Any, TypeId};
use std::collections::BTreeSet;
use std::sync::Arc;

use orion_contracts::BoxFuture;

use crate::error::RuntimeError;

use super::{AsyncProviderEntry, ProviderEntry, Scope, ProviderCatalog};

impl ProviderCatalog {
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
        if self.entries.contains_key(&id) || self.async_entries.contains_key(&id) {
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
        if self.entries.contains_key(&id) || self.async_entries.contains_key(&id) {
            return Err(RuntimeError::ProviderAlreadyRegistered);
        }
        self.type_names.insert(id, core::any::type_name::<T>());
        self.entries.insert(
            id,
            ProviderEntry {
                scope: Scope::Singleton,
                deps,
                factory: Box::new(move || Arc::new(factory())),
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
        let Some(existing) = self.entries.get_mut(&id) else {
            return Err(RuntimeError::ProviderNotFound);
        };
        existing.scope = scope;
        existing.deps = deps;
        existing.factory = Box::new(move || Arc::new(factory()));
        existing.cached = None;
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
        if self.entries.contains_key(&id) || self.async_entries.contains_key(&id) {
            return Err(RuntimeError::ProviderAlreadyRegistered);
        }
        self.type_names.insert(id, core::any::type_name::<T>());
        let erased: super::AsyncFactory = Arc::new(move || {
            let future = factory();
            Box::pin(async move {
                future.await.map(|value| {
                    let erased: Arc<dyn Any + Send + Sync> = Arc::new(value);
                    erased
                })
            })
        });
        self.async_entries.insert(
            id,
            AsyncProviderEntry {
                scope,
                deps,
                factory: erased,
                cached: None,
            },
        );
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
        let Some(entry) = self.entries.get_mut(&id) else {
            return Err(RuntimeError::ProviderNotFound);
        };
        if entry.scope == Scope::RequestScope {
            return Err(RuntimeError::SingletonRequestCapture);
        }
        let scope = entry.scope;
        let raw = match scope {
            Scope::Singleton => {
                if let Some(ref cached) = entry.cached {
                    Arc::clone(cached)
                } else {
                    let built = (entry.factory)();
                    entry.cached = Some(Arc::clone(&built));
                    built
                }
            }
            Scope::Transient => (entry.factory)(),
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
        let is_request_scoped = |dep_id: &TypeId| {
            self.entries
                .get(dep_id)
                .is_some_and(|dep| dep.scope == Scope::RequestScope)
                || self
                    .async_entries
                    .get(dep_id)
                    .is_some_and(|dep| dep.scope == Scope::RequestScope)
        };
        for entry in self.entries.values() {
            if entry.scope == Scope::Singleton && entry.deps.iter().any(is_request_scoped) {
                return Err(RuntimeError::SingletonRequestCapture);
            }
        }
        for entry in self.async_entries.values() {
            if entry.scope == Scope::Singleton && entry.deps.iter().any(is_request_scoped) {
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
        let ids: Vec<TypeId> = self.entries.keys().copied().collect();
        let mut temp = BTreeSet::new();
        let mut perm = BTreeSet::new();
        let mut order = Vec::new();
        for id in ids {
            self.visit_provider(id, &mut temp, &mut perm, &mut order)?;
        }
        let mut constructed = 0_usize;
        for id in order {
            let built_opt = match self.entries.get_mut(&id) {
                Some(entry) if entry.eager && entry.scope == Scope::Singleton && entry.cached.is_none() => {
                    let built = (entry.factory)();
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
        if let Some(entry) = self.entries.get(&id) {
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
