//! Strict duplicate checking, overrides, async deps, and eager boot for `ProviderCatalog`.

use std::any::{Any, TypeId};
use std::collections::BTreeSet;
use std::sync::Arc;

use orion_contracts::BoxFuture;

use crate::error::RuntimeError;

use super::{ProviderBuild, ProviderRecord, Scope, ProviderCatalog};

/// Per-provider construction and failure counters recorded by [`ProviderCatalog`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderVitalEntry {
    /// Registered type name, or its debug identifier when unnamed.
    pub name: String,
    /// Successful constructions recorded for this provider.
    pub constructs: u64,
    /// Failed constructions recorded for this provider.
    pub errors: u64,
    /// Most recent failure reason, when any failure occurred.
    pub latest_failure: Option<String>,
}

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

    /// Returns per-provider construction and failure counters sorted by type name.
    #[must_use]
    pub fn provider_vitals(&self) -> Vec<ProviderVitalEntry> {
        let mut out: Vec<ProviderVitalEntry> = self
            .health
            .iter()
            .map(|(type_id, counters)| ProviderVitalEntry {
                name: self.type_names.get(type_id).map_or_else(|| format!("{type_id:?}"), |name| String::from(*name)),
                constructs: counters.constructs,
                errors: counters.errors,
                latest_failure: counters.latest_failure.clone(),
            })
            .collect();
        out.sort_by(|left, right| left.name.cmp(&right.name));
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

    /// Replaces an existing provider factory with a synchronous factory,
    /// clearing any cached singleton or stale async registration while preserving `eager`.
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
        let eager = self
            .lookup_provider(&id)
            .or_else(|| self.lookup_async_provider(&id))
            .is_some_and(|(_, record)| record.eager)
            && scope == Scope::Singleton;
        self.async_singletons.remove(&id);
        self.async_transients.remove(&id);
        self.async_request_scoped.remove(&id);
        self.insert_provider(
            scope,
            id,
            ProviderRecord {
                deps,
                build: ProviderBuild::Sync(Box::new(move || Arc::new(factory()))),
                cached: None,
                eager,
            },
        );
        Ok(())
    }

    /// Replaces an existing provider factory with an async factory,
    /// clearing any stale synchronous registration while preserving `eager`.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::ProviderNotFound`] when `T` has not been registered yet.
    pub fn replace_async_provider<T, F>(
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
        if !self.contains_provider(&id) && !self.contains_async_provider(&id) {
            return Err(RuntimeError::ProviderNotFound);
        }
        let eager = self
            .lookup_provider(&id)
            .or_else(|| self.lookup_async_provider(&id))
            .is_some_and(|(_, record)| record.eager)
            && scope == Scope::Singleton;
        self.singletons.remove(&id);
        self.transients.remove(&id);
        self.request_scoped.remove(&id);
        self.register_async_in(scope, deps, factory);
        if eager && let Some(record) = self.async_singletons.get_mut(&id) {
            record.eager = true;
        }
        Ok(())
    }

    /// Registers an eager async singleton constructed and validated during [`Self::build_eager_async`].
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::ProviderAlreadyRegistered`] if `T` already has an async registration.
    pub fn register_async_eager<T, F>(
        &mut self,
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
        self.register_async_in(Scope::Singleton, deps, factory);
        if let Some(record) = self.async_singletons.get_mut(&id) {
            record.eager = true;
        }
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

    /// Resolves an optional synchronous provider: returns `Ok(None)` only when
    /// unregistered, propagating scope violations as `Err`.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SingletonRequestCapture`] when `T` is registered as [`Scope::RequestScope`].
    pub fn resolve_optional<T: Any + Send + Sync + 'static>(
        &mut self,
    ) -> Result<Option<Arc<T>>, RuntimeError> {
        let id = TypeId::of::<T>();
        if !self.contains_provider(&id) {
            return Ok(None);
        }
        self.resolve_strict::<T>().map(Some)
    }

    /// Resolves an optional async provider: returns `Ok(None)` only when
    /// unregistered, propagating factory errors as `Err`.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError`] when the registered async factory fails.
    pub async fn resolve_optional_async<T: Any + Send + Sync + 'static>(
        &mut self,
    ) -> Result<Option<Arc<T>>, RuntimeError> {
        let id = TypeId::of::<T>();
        if !self.contains_async_provider(&id) {
            return Ok(None);
        }
        self.try_resolve_async::<T>().await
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
        let mut newly_built = false;
        let raw = match scope {
            Scope::Singleton => {
                if let Some(ref cached) = entry.cached {
                    Arc::clone(cached)
                } else if let ProviderBuild::Sync(factory) = &entry.build {
                    let built = factory();
                    entry.cached = Some(Arc::clone(&built));
                    newly_built = true;
                    built
                } else {
                    return Err(RuntimeError::ProviderNotFound);
                }
            }
            Scope::Transient => match &entry.build {
                ProviderBuild::Sync(factory) => {
                    newly_built = true;
                    factory()
                }
                ProviderBuild::Async(_) => return Err(RuntimeError::ProviderNotFound),
            },
            Scope::RequestScope => return Err(RuntimeError::SingletonRequestCapture),
        };
        if newly_built {
            self.record_construct(id);
        }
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

    /// Validates scopes, deferred slots, and dependency cycles without invoking any factory.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError`] on scope capture, missing deferred provider, or cycle.
    pub fn validate_graph(&self) -> Result<Vec<TypeId>, RuntimeError> {
        self.validate_scopes()?;
        self.validate_deferred_slots()?;
        let ids: Vec<TypeId> = self.provider_ids();
        let (mut temp, mut perm, mut order) = (BTreeSet::new(), BTreeSet::new(), Vec::new());
        for id in ids { self.visit_provider(id, &mut temp, &mut perm, &mut order)?; }
        Ok(order)
    }

    /// Counts all registered sync and async eager singletons.
    #[must_use]
    pub fn eager_provider_count(&self) -> usize {
        self.singletons.values().filter(|e| e.eager).count()
            + self.async_singletons.values().filter(|e| e.eager).count()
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
        let order = self.validate_graph()?;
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
                self.record_construct(id);
                self.publish_forward(id, &built);
                constructed += 1;
            }
        }
        Ok(constructed)
    }

    /// Validates scopes and cycles, then eagerly builds uncached sync and async eager
    /// singletons in topological order, rolling back newly cached instances on failure.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError`] on scope capture, cycle, or async factory failure.
    pub async fn build_eager_async(&mut self) -> Result<usize, RuntimeError> {
        let order = self.validate_graph()?;
        let (mut sync_constructed, mut async_constructed) = (Vec::new(), Vec::new());
        let mut pending_publish: Vec<(TypeId, Arc<dyn Any + Send + Sync>)> = Vec::new();
        for id in order {
            if let Some(entry) = self.singletons.get_mut(&id) && entry.eager && entry.cached.is_none() {
                let ProviderBuild::Sync(factory) = &entry.build else { return Err(RuntimeError::ProviderNotFound) };
                let built = factory();
                entry.cached = Some(Arc::clone(&built));
                self.record_construct(id);
                pending_publish.push((id, built));
                sync_constructed.push(id);
            }
            let async_factory = match self.async_singletons.get(&id) {
                Some(entry) if entry.eager && entry.cached.is_none() => match &entry.build {
                    ProviderBuild::Async(factory) => Some(Arc::clone(factory)),
                    ProviderBuild::Sync(_) => None,
                },
                _ => None,
            };
            if let Some(factory) = async_factory {
                match factory().await {
                    Ok(built) => {
                        if let Some(entry) = self.async_singletons.get_mut(&id) { entry.cached = Some(Arc::clone(&built)); }
                        self.record_construct(id);
                        pending_publish.push((id, built));
                        async_constructed.push(id);
                    }
                    Err(error) => {
                        self.record_error(id, error.to_string());
                        self.fail_forward(id, error.to_string());
                        for rollback_id in async_constructed.into_iter().rev() {
                            if let Some(entry) = self.async_singletons.get_mut(&rollback_id) { entry.cached = None; }
                        }
                        for rollback_id in sync_constructed.into_iter().rev() {
                            if let Some(entry) = self.singletons.get_mut(&rollback_id) { entry.cached = None; }
                        }
                        return Err(error);
                    }
                }
            }
        }
        for (id, built) in pending_publish { self.publish_forward(id, &built); }
        Ok(sync_constructed.len() + async_constructed.len())
    }

    fn validate_deferred_slots(&self) -> Result<(), RuntimeError> {
        let missing: Vec<TypeId> = self.deferred_slots.keys().copied().filter(|id| !self.contains_provider(id) && !self.contains_async_provider(id)).collect();
        if !missing.is_empty() {
            for id in missing { self.fail_forward(id, String::from("deferred provider not registered")); }
            return Err(RuntimeError::ProviderNotFound);
        }
        Ok(())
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
        if !temp.insert(id) { return Err(RuntimeError::DiCycleDetected); }
        if !self.contains_provider(&id) && !self.contains_async_provider(&id) { return Err(RuntimeError::ProviderNotFound); }
        if let Some((_, entry)) = self.lookup_provider(&id) {
            for &dep in &entry.deps {
                self.visit_provider(dep, temp, perm, order)?;
            }
        }
        if let Some((_, entry)) = self.lookup_async_provider(&id) {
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
