//! Provider override composition for the application builder.

use std::any::{Any, TypeId};

use orion_runtime::{ProviderCatalog, RuntimeError, Scope};

use crate::builder::AppBuilder;

/// One deferred provider override applied before eager initialization.
pub(crate) type ProviderOverride =
    Box<dyn FnOnce(&mut ProviderCatalog) -> Result<(), RuntimeError> + Send>;

impl std::fmt::Debug for AppBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppBuilder")
            .field("mode", &self.mode)
            .field("bind", &self.bind)
            .field("invoker", &self.invoker.is_some())
            .finish_non_exhaustive()
    }
}

impl AppBuilder {
    /// Replaces a registered singleton provider before eager initialization on `build()`.
    #[must_use]
    pub fn with_singleton_replacement<T, F>(mut self, deps: Vec<TypeId>, factory: F) -> Self
    where
        T: Any + Send + Sync + 'static,
        F: Fn() -> T + Send + Sync + 'static,
    {
        self.container_overrides.push(Box::new(move |catalog| {
            catalog.replace_provider::<T, F>(Scope::Singleton, deps, factory)
        }));
        self
    }

    /// Applies queued overrides to `container` before `build_eager`.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::ProviderNotFound`] when an override target is absent.
    pub(crate) fn apply_container_overrides(
        &mut self,
        container: &mut ProviderCatalog,
    ) -> Result<(), RuntimeError> {
        for replacement in std::mem::take(&mut self.container_overrides) {
            replacement(container)?;
        }
        Ok(())
    }
}
