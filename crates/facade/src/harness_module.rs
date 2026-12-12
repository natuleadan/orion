//! Automatic task cleanup on `Drop` for [`TestHarness`] and an isolated
//! module compiler verifying graph boot order and eager DI initialization.

use std::any::{Any, TypeId};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use orion_contracts::{DomainError, ErrorKind};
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
    graph: ModuleGraph,
    container: ProviderCatalog,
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
        self.graph.add_module(name, deps);
        self
    }

    /// Registers a lazy singleton provider, rejecting duplicates on [`Self::compile`].
    #[must_use]
    pub fn register_singleton<T, F>(mut self, deps: Vec<TypeId>, factory: F) -> Self
    where
        T: Any + Send + Sync + 'static,
        F: Fn() -> T + Send + Sync + 'static,
    {
        if let Err(err) = self.container.try_register::<T, F>(Scope::Singleton, deps, factory)
            && self.error.is_none()
        {
            self.error = Some(runtime_err(&err));
        }
        self
    }

    /// Registers an eager singleton constructed and validated during [`Self::compile`].
    #[must_use]
    pub fn register_eager<T, F>(mut self, deps: Vec<TypeId>, factory: F) -> Self
    where
        T: Any + Send + Sync + 'static,
        F: Fn() -> T + Send + Sync + 'static,
    {
        if let Err(err) = self.container.register_eager::<T, F>(deps, factory)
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
        if let Err(err) = self.container.replace_provider::<T, F>(Scope::Singleton, deps, factory)
            && self.error.is_none()
        {
            self.error = Some(runtime_err(&err));
        }
        self
    }

    /// Validates the topological module boot order, checks DI scopes, builds eager
    /// singletons and binds an isolated [`TestHarness`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`TEST_MODULE_COMPILE_ERROR`) on registration,
    /// cycle or scope failure.
    pub fn compile(mut self) -> Result<BuiltHarnessModule, DomainError> {
        if let Some(err) = self.error {
            return Err(err);
        }
        let boot_order = self.graph.boot_order().map_err(|e| runtime_err(&e))?;
        let eager_built = self.container.build_eager().map_err(|e| runtime_err(&e))?;
        Ok(BuiltHarnessModule {
            graph: self.graph,
            boot_order,
            eager_built,
            container: self.container,
            harness: TestHarness::new(),
        })
    }
}

/// Compiled isolated module context with topological graph, DI container and [`TestHarness`].
#[derive(Debug)]
pub struct BuiltHarnessModule {
    graph: ModuleGraph,
    boot_order: Vec<&'static str>,
    eager_built: usize,
    container: ProviderCatalog,
    harness: TestHarness,
}

impl BuiltHarnessModule {
    /// Returns the compiled module dependency graph.
    #[must_use]
    pub const fn graph(&self) -> &ModuleGraph {
        &self.graph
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
    pub const fn container(&self) -> &ProviderCatalog {
        &self.container
    }

    /// Returns a mutable reference to the initialized service container.
    #[must_use]
    pub const fn container_mut(&mut self) -> &mut ProviderCatalog {
        &mut self.container
    }

    /// Resolves a compiled provider of type `T`.
    pub fn resolve<T: Any + Send + Sync + 'static>(&mut self) -> Option<Arc<T>> {
        self.container.try_resolve::<T>()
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
