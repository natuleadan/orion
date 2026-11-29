//! Composition root with explicit start modes and injectable wiring.
//!
//! The builder is the only place where transports, policies and the operation
//! port are assembled. Every dependency is explicit and feature-gated, so a
//! consumer never pays for a transport it did not select.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use orion_contracts::{
    BoxFuture, CancellationToken, CallContext, CorrelationId, DomainError, ErrorKind, OperationCall,
    OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid,
};

use crate::http_server::serve_http;
use crate::mux::ProtocolMux;
use crate::pipeline::{Pipeline, PipelineRequest};

/// Listener address selected at composition time.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "fixed listener address set")]
pub enum BindAddress {
    /// TCP socket for HTTP/1.1 and HTTP/2 cleartext.
    Tcp(SocketAddr),
    /// UDP socket reserved for datagram adapters.
    Udp(SocketAddr),
    /// Unix domain socket (`#[cfg(unix)]`).
    #[cfg(unix)]
    Unix(PathBuf),
}

/// Runtime start mode selected at composition time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(clippy::exhaustive_enums, reason = "fixed start mode set")]
pub enum StartMode {
    /// HTTP listener only.
    Serve,
    /// HTTP listener plus background worker loop.
    ServeAndWork,
    /// Background worker loop only.
    WorkOnly,
    /// Library embedding with no owned listener.
    Embedded,
    /// Alias for [`StartMode::ServeAndWork`] with all adapters enabled.
    All,
}

impl StartMode {
    /// Returns whether this mode owns a network listener.
    pub const fn serves(self) -> bool {
        matches!(self, Self::Serve | Self::ServeAndWork | Self::All)
    }

    /// Returns whether this mode runs the background worker loop.
    pub const fn works(self) -> bool {
        matches!(self, Self::WorkOnly | Self::ServeAndWork | Self::All)
    }
}

impl std::fmt::Debug for AppBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppBuilder")
            .field("mode", &self.mode)
            .field("bind", &self.bind)
            .field("invoker", &self.invoker.is_some())
            .finish_non_exhaustive()
    }
}

/// Explicit composition root for an Orion application.
pub struct AppBuilder {
    mode: StartMode,
    bind: Option<BindAddress>,
    admin_bind: Option<SocketAddr>,
    admission: Option<crate::admission::ConnectionAdmission>,
    metrics: Option<Arc<crate::admission::ProviderVitals>>,
    mux: ProtocolMux,
    invoker: Option<Arc<dyn OperationInvoker>>,
    factory: Arc<dyn Fn() -> Pipeline + Send + Sync>,
    cancellation: CancellationToken,
}

impl Default for AppBuilder {
    fn default() -> Self {
        Self {
            mode: StartMode::Serve,
            bind: None,
            admin_bind: None,
            admission: None,
            metrics: None,
            mux: ProtocolMux::new(),
            invoker: None,
            factory: Arc::new(Pipeline::new),
            cancellation: CancellationToken::new(),
        }
    }
}

impl AppBuilder {
    /// Creates an empty builder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Selects the start mode.
    #[must_use]
    pub const fn with_mode(mut self, mode: StartMode) -> Self {
        self.mode = mode;
        self
    }

    /// Selects the listener address.
    #[must_use]
    pub fn with_bind(mut self, bind: BindAddress) -> Self {
        self.bind = Some(bind);
        self
    }

    /// Adds a dedicated administrative probe listener.
    #[must_use]
    pub const fn with_admin_bind(mut self, addr: SocketAddr) -> Self {
        self.admin_bind = Some(addr);
        self
    }

    /// Installs orthogonal socket and in-flight request limits.
    #[must_use]
    pub fn with_admission(mut self, admission: crate::admission::ConnectionAdmission) -> Self {
        self.admission = Some(admission);
        self
    }

    /// Registers a provider health source exposed as `/_metrics`.
    #[must_use]
    pub fn with_metrics(mut self, metrics: Arc<crate::admission::ProviderVitals>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Registers a protocol adapter on the mux.
    #[must_use]
    pub fn with_mux(mut self, mux: ProtocolMux) -> Self {
        self.mux = mux;
        self
    }

    /// Registers the operation invoker.
    #[must_use]
    pub fn with_invoker(mut self, invoker: Arc<dyn OperationInvoker>) -> Self {
        self.invoker = Some(invoker);
        self
    }

    /// Replaces the per-request pipeline factory.
    #[must_use]
    pub fn with_pipeline_factory(
        mut self,
        factory: Arc<dyn Fn() -> Pipeline + Send + Sync>,
    ) -> Self {
        self.factory = factory;
        self
    }

    /// Shares a cancellation token with the composed application.
    #[must_use]
    pub fn with_cancellation(mut self, cancellation: CancellationToken) -> Self {
        self.cancellation = cancellation;
        self
    }

    /// Validates the composition and produces a runnable [`App`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when a serving mode has no listener or no
    /// operation invoker was registered.
    pub fn build(self) -> Result<App, DomainError> {
        if self.mode.serves() && self.bind.is_none() {
            return Err(missing("listener address"));
        }
        if self.mode != StartMode::Embedded && self.invoker.is_none() {
            return Err(missing("operation invoker"));
        }
        Ok(App {
            mode: self.mode,
            bind: self.bind,
            admin_bind: self.admin_bind,
            admission: self.admission,
            metrics: self.metrics,
            mux: Arc::new(self.mux),
            invoker: self.invoker,
            factory: self.factory,
            cancellation: self.cancellation,
        })
    }
}

impl std::fmt::Debug for App {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("App")
            .field("mode", &self.mode)
            .field("bind", &self.bind)
            .field("invoker", &self.invoker.is_some())
            .finish_non_exhaustive()
    }
}

/// Runnable application assembled by [`AppBuilder`].
pub struct App {
    mode: StartMode,
    bind: Option<BindAddress>,
    admin_bind: Option<SocketAddr>,
    admission: Option<crate::admission::ConnectionAdmission>,
    metrics: Option<Arc<crate::admission::ProviderVitals>>,
    mux: Arc<ProtocolMux>,
    invoker: Option<Arc<dyn OperationInvoker>>,
    factory: Arc<dyn Fn() -> Pipeline + Send + Sync>,
    cancellation: CancellationToken,
}

impl App {
    /// Returns the selected start mode.
    pub const fn mode(&self) -> StartMode {
        self.mode
    }

    /// Returns a handle to the shared cancellation token.
    pub fn cancellation(&self) -> CancellationToken {
        self.cancellation.clone()
    }

    /// Returns the selected listener address.
    pub const fn bind(&self) -> Option<&BindAddress> {
        self.bind.as_ref()
    }

    /// Runs the selected start mode until cancellation.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the listener cannot bind or the worker
    /// cannot dispatch an operation.
    pub async fn run(&self) -> Result<(), DomainError> {
        match self.mode {
            StartMode::Embedded => Ok(()),
            StartMode::WorkOnly => self.run_work().await,
            StartMode::Serve => self.run_serve().await,
            StartMode::ServeAndWork | StartMode::All => {
                tokio::select! {
                    result = self.run_serve() => result,
                    result = self.run_work() => result,
                }
            }
        }
    }

    async fn run_serve(&self) -> Result<(), DomainError> {
        let Some(bind) = self.bind.as_ref() else {
            return Err(missing("listener address"));
        };
        match bind {
            BindAddress::Tcp(addr) => {
                let http = serve_http(
                    *addr,
                    Arc::clone(&self.mux),
                    Arc::clone(self.invoker.as_ref().ok_or_else(|| missing("operation invoker"))?),
                    Arc::clone(&self.factory),
                    self.admission.clone(),
                    self.cancellation.clone(),
                );
                match self.admin_bind {
                    Some(admin) => {
                        tokio::select! {
                            result = http => result,
                            result = crate::http_server::serve_admin(
                                admin,
                                self.cancellation.clone(),
                                self.metrics.clone(),
                            ) => result,
                        }
                    }
                    None => http.await,
                }
            }
            BindAddress::Udp(_) => Err(unsupported("udp listener")),
            #[cfg(unix)]
            BindAddress::Unix(_) => Err(unsupported("unix listener")),
        }
    }

    async fn run_work(&self) -> Result<(), DomainError> {
        let invoker = Arc::clone(self.invoker.as_ref().ok_or_else(|| missing("operation invoker"))?);
        let cancellation = self.cancellation.clone();
        while !cancellation.is_cancelled() {
            let ctx = CallContext::new(
                TenantScope::Global,
                CorrelationId::new(Uuid::from_bytes([0; 16])),
                cancellation.clone(),
                ReadConsistency::Primary,
                ProjectionRole::Public,
            );
            let call = OperationCall {
                operation: String::from("work.tick"),
                payload: Vec::new(),
                metadata: std::collections::BTreeMap::new(),
            };
            let headers = std::collections::BTreeMap::new();
            let request = PipelineRequest::new(&ctx, &call, invoker.as_ref(), &headers, "WORK", "/work");
            let _ = (self.factory)().invoke(request).await?;
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        Ok(())
    }
}

fn missing(what: &'static str) -> DomainError {
    DomainError::new(
        ErrorKind::InvalidInput,
        "APP_MISSING_DEPENDENCY",
        what,
    )
}

fn unsupported(what: &'static str) -> DomainError {
    DomainError::new(
        ErrorKind::Unavailable,
        "APP_UNSUPPORTED_BIND",
        what,
    )
}

/// Type alias for a boxed invoker future used by custom work loops.
pub type BoxedInvocation<'a> = BoxFuture<'a, Result<OperationOutput, DomainError>>;
