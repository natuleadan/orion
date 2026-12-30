//! Automatic task cleanup on `Drop` for [`TestHarness`] and an isolated
//! module compiler verifying graph boot order and eager DI initialization.

use std::any::{Any, TypeId};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use orion_contracts::{BoxFuture, DomainError, ErrorKind};
use orion_runtime::{ModuleGraph, RuntimeError, Scope, ProviderCatalog};

use crate::harness::TestHarness;

impl Drop for TestHarness {
    fn drop(&mut self) {
        self.shut_down.store(true, Ordering::Release);
        let _ = self.shutdown_tx.send(true);
        for handle in self.tasks.drain(..) {
            handle.abort();
        }
    }
}

fn runtime_err(err: &RuntimeError) -> DomainError {
    let message = match err {
        RuntimeError::DiCycleDetected => "dependency cycle detected during module compile",
        RuntimeError::ProviderAlreadyRegistered => "duplicate provider registered in test module",
        RuntimeError::ProviderNotFound => "provider override target is not registered",
        RuntimeError::SingletonRequestCapture => "invalid singleton-to-request dependency capture",
        _ => "module compilation failed",
    };
    DomainError::new(ErrorKind::InvalidInput, "TEST_MODULE_COMPILE_ERROR", message)
}

/// Isolated module graph and DI compiler for harness tests.
#[derive(Debug, Default)]
pub struct HarnessModulePlan {
    wiring: ModuleGraph,
    catalog: ProviderCatalog,
    error: Option<DomainError>,
}

impl HarnessModulePlan {
    /// Creates an empty isolated module builder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Declares a module node and its module dependencies in the test graph.
    #[must_use]
    pub fn add_module(mut self, name: &'static str, deps: Vec<&'static str>) -> Self {
        self.wiring.add_module(name, deps);
        self
    }

    /// Replaces an already-registered module's dependencies (fails on [`Self::assemble`] if unregistered).
    #[must_use]
    pub fn override_module(mut self, name: &'static str, deps: Vec<&'static str>) -> Self {
        if let Err(err) = self.wiring.replace_module(name, deps)
            && self.error.is_none()
        {
            self.error = Some(runtime_err(&err));
        }
        self
    }

    /// Registers a lazy singleton provider, rejecting duplicates on [`Self::assemble`].
    #[must_use]
    pub fn register_singleton<T, F>(mut self, deps: Vec<TypeId>, factory: F) -> Self
    where
        T: Any + Send + Sync + 'static,
        F: Fn() -> T + Send + Sync + 'static,
    {
        if let Err(err) = self.catalog.try_register::<T, F>(Scope::Singleton, deps, factory)
            && self.error.is_none()
        {
            self.error = Some(runtime_err(&err));
        }
        self
    }

    /// Registers an eager singleton constructed and validated during [`Self::assemble`].
    #[must_use]
    pub fn register_eager<T, F>(mut self, deps: Vec<TypeId>, factory: F) -> Self
    where
        T: Any + Send + Sync + 'static,
        F: Fn() -> T + Send + Sync + 'static,
    {
        if let Err(err) = self.catalog.register_eager::<T, F>(deps, factory)
            && self.error.is_none()
        {
            self.error = Some(runtime_err(&err));
        }
        self
    }

    /// Replaces an existing singleton factory with a test double.
    #[must_use]
    pub fn override_singleton<T, F>(mut self, deps: Vec<TypeId>, factory: F) -> Self
    where
        T: Any + Send + Sync + 'static,
        F: Fn() -> T + Send + Sync + 'static,
    {
        if let Err(err) = self.catalog.replace_provider::<T, F>(Scope::Singleton, deps, factory)
            && self.error.is_none()
        {
            self.error = Some(runtime_err(&err));
        }
        self
    }

    /// Replaces an existing singleton with an async test factory (lazy resolution).
    ///
    /// Async overrides are constructed on first [`BuiltHarnessModule::resolve_async`]
    /// call, including for eager registrations; they are not built during
    /// [`Self::assemble`].
    #[must_use]
    pub fn override_async_factory<T, F>(mut self, deps: Vec<TypeId>, factory: F) -> Self
    where
        T: Any + Send + Sync + 'static,
        F: Fn() -> BoxFuture<'static, Result<T, RuntimeError>> + Send + Sync + 'static,
    {
        if let Err(err) = self.catalog.replace_async_provider::<T, F>(Scope::Singleton, deps, factory)
            && self.error.is_none()
        {
            self.error = Some(runtime_err(&err));
        }
        self
    }

    /// Dry-run validates module boot order, explicit module `allowlist`, and DI graph
    /// without invoking any eager provider factory or spawning a [`TestHarness`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] on graph/DI violation or if any module is outside `allowlist`.
    pub fn assemble_preview(
        self,
        allowlist: &[&'static str],
    ) -> Result<ModuleAssemblyPreview, DomainError> {
        if let Some(err) = self.error {
            return Err(err);
        }
        let boot_order = self
            .wiring
            .preview_boot_order()
            .map_err(|e| runtime_err(&e))?;
        for module in &boot_order {
            if !allowlist.contains(module) {
                return Err(DomainError::with_owned_message(
                    ErrorKind::InvalidInput,
                    "TEST_MODULE_ALLOWLIST_VIOLATION",
                    format!("module '{module}' is not permitted by preview allowlist"),
                ));
            }
        }
        let providers = self
            .catalog
            .validate_graph()
            .map_err(|e| runtime_err(&e))?;
        Ok(ModuleAssemblyPreview {
            boot_order,
            provider_count: providers.len(),
            eager_provider_count: self.catalog.eager_provider_count(),
        })
    }

    /// Validates the topological module boot order, checks DI scopes, builds eager
    /// singletons and binds an isolated [`TestHarness`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`TEST_MODULE_COMPILE_ERROR`) on registration,
    /// cycle or scope failure.
    pub fn assemble(mut self) -> Result<BuiltHarnessModule, DomainError> {
        if let Some(err) = self.error {
            return Err(err);
        }
        let boot_order = self.wiring.boot_order().map_err(|e| runtime_err(&e))?;
        let eager_built = self.catalog.build_eager().map_err(|e| runtime_err(&e))?;
        Ok(BuiltHarnessModule {
            wiring: self.wiring,
            boot_order,
            eager_built,
            catalog: self.catalog,
            harness: TestHarness::new(),
        })
    }
}

/// Compiled isolated module context with topological graph, DI container and [`TestHarness`].
#[derive(Debug)]
pub struct BuiltHarnessModule {
    wiring: ModuleGraph,
    boot_order: Vec<&'static str>,
    eager_built: usize,
    catalog: ProviderCatalog,
    harness: TestHarness,
}

impl BuiltHarnessModule {
    /// Returns the compiled module dependency graph.
    #[must_use]
    pub const fn wiring(&self) -> &ModuleGraph {
        &self.wiring
    }

    /// Returns the validated topological boot order.
    #[must_use]
    pub fn boot_order(&self) -> &[&'static str] {
        &self.boot_order
    }

    /// Returns how many eager singletons were built at compile time.
    #[must_use]
    pub const fn eager_built(&self) -> usize {
        self.eager_built
    }

    /// Returns a shared reference to the initialized service container.
    #[must_use]
    pub const fn catalog(&self) -> &ProviderCatalog {
        &self.catalog
    }

    /// Returns a mutable reference to the initialized service container.
    #[must_use]
    pub const fn catalog_mut(&mut self) -> &mut ProviderCatalog {
        &mut self.catalog
    }

    /// Resolves a compiled provider of type `T`.
    pub fn resolve<T: Any + Send + Sync + 'static>(&mut self) -> Option<Arc<T>> {
        self.catalog.try_resolve::<T>()
    }

    /// Resolves an async singleton override, falling back to a synchronous provider.
    pub async fn resolve_async<T: Any + Send + Sync + 'static>(&mut self) -> Option<Arc<T>> {
        match self.catalog.try_resolve_async::<T>().await {
            Ok(value) => value,
            Err(RuntimeError::ProviderNotFound) => self.catalog.try_resolve::<T>(),
            Err(_) => None,
        }
    }

    /// Returns the isolated [`TestHarness`].
    #[must_use]
    pub const fn harness(&self) -> &TestHarness {
        &self.harness
    }

    /// Returns a mutable handle to the isolated [`TestHarness`].
    #[must_use]
    pub const fn harness_mut(&mut self) -> &mut TestHarness {
        &mut self.harness
    }

    /// Gracefully drains tracked harness tasks; dropping the module also aborts remaining tasks.
    pub async fn shutdown(self) {
        self.harness.shutdown().await;
    }
}

/// Dry-run summary returned by [`HarnessModulePlan::assemble_preview`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ModuleAssemblyPreview {
    /// Validated topological boot order.
    pub boot_order: Vec<&'static str>,
    /// Total validated DI providers in the graph.
    pub provider_count: usize,
    /// Number of eager singletons that would be built on full assembly.
    pub eager_provider_count: usize,
}

#[cfg(test)]
mod tests {
    use super::HarnessModulePlan;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn override_module_and_assemble_preview_validate_without_invoking_factories() {
        let built = Arc::new(AtomicUsize::new(0));
        let b_c = Arc::clone(&built);
        let preview = HarnessModulePlan::new()
            .add_module("db", vec![])
            .add_module("api", vec!["db"])
            .override_module("api", vec![])
            .register_eager::<u32, _>(vec![], move || {
                b_c.fetch_add(1, Ordering::Relaxed);
                7
            })
            .assemble_preview(&["db", "api"])
            .expect("preview passes");
        assert_eq!(preview.provider_count, 1);
        assert_eq!(preview.eager_provider_count, 1);
        assert_eq!(built.load(Ordering::Relaxed), 0, "dry-run must not invoke eager factory");

        let denied = HarnessModulePlan::new()
            .add_module("db", vec![])
            .add_module("secret", vec![])
            .assemble_preview(&["db"])
            .expect_err("disallowed module rejected");
        assert_eq!(denied.code(), "TEST_MODULE_ALLOWLIST_VIOLATION");

        let missing = HarnessModulePlan::new()
            .override_module("ghost", vec![])
            .assemble_preview(&[])
            .expect_err("unregistered override fails");
        assert_eq!(missing.code(), "TEST_MODULE_COMPILE_ERROR");
    }
}
