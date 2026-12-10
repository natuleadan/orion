//! Typed service registration and client calls over the gRPC ports.
//!
//! A consumer declares a service once as a [`GrpcService`] (name,
//! methods, handler) and registers it in a [`TypedGrpcRegistry`]:
//! the same registry serves network dispatch through
//! [`GrpcServiceInvoker`] (an `OperationInvoker` for facade
//! composition) or in-process through [`RegistryTransport`] (an
//! `OutboundGrpcPort`), and clients call it through
//! [`TypedGrpcClient`] or by name through [`GrpcClientRegistry`].
//! Service selection is always by trait; method names remain wire
//! strings validated by the handler. Endpoint resolution stays
//! consumer-owned: the registry maps names to ports, and discovery
//! (when present) only changes which port a name resolves to.
//!
//! # Examples
//!
//! ```
//! use std::collections::BTreeMap;
//! use orion_transport_grpc::{GrpcService, GrpcStatus, TypedGrpcRegistry};
//!
//! #[derive(Debug)]
//! struct Echo;
//!
//! impl GrpcService for Echo {
//!     const SERVICE_NAME: &'static str = "orion.v1.Echo";
//!
//!     fn handle(
//!         &self,
//!         method: &str,
//!         payload: &[u8],
//!         _metadata: &BTreeMap<String, String>,
//!     ) -> Result<Vec<u8>, GrpcStatus> {
//!         match method {
//!             "Ping" => Ok(payload.to_vec()),
//!             _ => Err(GrpcStatus::Unimplemented),
//!         }
//!     }
//! }
//!
//! let mut registry = TypedGrpcRegistry::new();
//! registry.register(Echo);
//! let mut metadata = BTreeMap::new();
//! assert_eq!(
//!     registry.handle("orion.v1.Echo", "Ping", b"hi", &mut metadata),
//!     Ok(b"hi".to_vec())
//! );
//! ```

use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::sync::Arc;

use orion_contracts::{
    BoxFuture, CallContext, DomainError, OperationCall, OperationInvoker, OperationOutput,
    OutboundGrpcPort,
};

use crate::status::GrpcStatus;
use crate::stream::{DEFAULT_INTERCEPTOR_CHAIN, GrpcInterceptorChain};

/// A typed gRPC service: name, declared methods, and handler.
pub trait GrpcService: Send + Sync {
    /// Fully-qualified service name (for example `orion.v1.Echo`).
    ///
    /// Must be non-empty and slash-free: the operation path is
    /// `/<service>/<method>`, so a name containing `/` could never
    /// be dispatched to.
    const SERVICE_NAME: &'static str;

    /// Declared method names served by this service.
    ///
    /// Documentation and reflection input only: the registry does
    /// not enforce this list against incoming calls. Handlers must
    /// reject undeclared methods themselves (typically
    /// [`GrpcStatus::Unimplemented`]). The default declares nothing.
    fn methods(&self) -> &'static [&'static str] {
        &[]
    }

    /// Handles one method call, returning the response payload.
    ///
    /// # Errors
    ///
    /// Returns [`GrpcStatus`] to fail the call (for example
    /// [`GrpcStatus::Unimplemented`] for undeclared methods).
    fn handle(
        &self,
        method: &str,
        payload: &[u8],
        metadata: &BTreeMap<String, String>,
    ) -> Result<Vec<u8>, GrpcStatus>;
}

/// Object-safe view over a [`GrpcService`] for registry storage.
pub trait GrpcDynService: Send + Sync {
    /// Returns the service's fully-qualified name.
    fn service_name(&self) -> &'static str;

    /// Handles one method call.
    ///
    /// # Errors
    ///
    /// Returns the serving service's [`GrpcStatus`] failure.
    fn handle_call(
        &self,
        method: &str,
        payload: &[u8],
        metadata: &BTreeMap<String, String>,
    ) -> Result<Vec<u8>, GrpcStatus>;
}

impl<T: GrpcService> GrpcDynService for T {
    fn service_name(&self) -> &'static str {
        T::SERVICE_NAME
    }

    fn handle_call(
        &self,
        method: &str,
        payload: &[u8],
        metadata: &BTreeMap<String, String>,
    ) -> Result<Vec<u8>, GrpcStatus> {
        self.handle(method, payload, metadata)
    }
}

/// Registry of typed services with the shared interceptor chain.
#[derive(Clone)]
pub struct TypedGrpcRegistry {
    services: Vec<Arc<dyn GrpcDynService>>,
    chain: &'static GrpcInterceptorChain<'static>,
}

impl std::fmt::Debug for TypedGrpcRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TypedGrpcRegistry")
            .field("services", &self.services.len())
            .finish_non_exhaustive()
    }
}

impl Default for TypedGrpcRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl TypedGrpcRegistry {
    /// Creates an empty registry with the default interceptor chain.
    #[must_use]
    pub fn new() -> Self {
        Self { services: Vec::new(), chain: &DEFAULT_INTERCEPTOR_CHAIN }
    }

    /// Replaces the interceptor chain applied before dispatch.
    #[must_use]
    pub const fn with_interceptor_chain(
        mut self,
        chain: &'static GrpcInterceptorChain<'static>,
    ) -> Self {
        self.chain = chain;
        self
    }

    /// Registers `service`, replacing any previous service of the same name.
    ///
    /// Registries are snapshots once wrapped: register before
    /// wrapping in an adapter or cloning, or later registrations on
    /// another clone will not be visible through existing adapters.
    pub fn register<S: GrpcService + 'static>(&mut self, service: S) -> &mut Self {
        self.register_arc(Arc::new(service))
    }

    /// Registers a shared service handle, replacing any same-named service.
    pub fn register_arc(&mut self, service: Arc<dyn GrpcDynService>) -> &mut Self {
        self.services.retain(|existing| existing.service_name() != service.service_name());
        self.services.push(service);
        self
    }

    /// Lists registered service names in registration order.
    #[must_use]
    pub fn service_names(&self) -> Vec<&'static str> {
        self.services.iter().map(|service| service.service_name()).collect()
    }

    /// Dispatches one call: interceptor chain first, then the typed handler.
    ///
    /// # Errors
    ///
    /// Returns the interceptor rejection status, or
    /// [`GrpcStatus::Unimplemented`] for unknown services.
    pub fn handle(
        &self,
        service: &str,
        method: &str,
        payload: &[u8],
        metadata: &mut BTreeMap<String, String>,
    ) -> Result<Vec<u8>, GrpcStatus> {
        self.chain.apply(&format!("/{service}/{method}"), metadata)?;
        let Some(found) = self.services.iter().find(|s| s.service_name() == service) else {
            return Err(GrpcStatus::Unimplemented);
        };
        found.handle_call(method, payload, metadata)
    }
}

fn dispatch_operation(
    registry: &TypedGrpcRegistry,
    ctx: &CallContext,
    call: &OperationCall,
) -> Result<OperationOutput, DomainError> {
    if ctx.cancellation().is_cancelled() {
        return Err(DomainError::from(GrpcStatus::Cancelled));
    }
    let trimmed = call.operation.strip_prefix('/').unwrap_or(&call.operation);
    let Some((service, method)) = trimmed.split_once('/') else {
        return Err(DomainError::from(GrpcStatus::InvalidArgument));
    };
    if service.is_empty() || method.is_empty() {
        return Err(DomainError::from(GrpcStatus::InvalidArgument));
    }
    let mut metadata = call.metadata.clone();
    match registry.handle(service, method, &call.payload, &mut metadata) {
        Ok(payload) => Ok(OperationOutput { status: 200, payload, metadata }),
        Err(status) => Err(DomainError::from(status)),
    }
}

/// [`OperationInvoker`] adapter serving a registry through facade composition.
#[derive(Debug, Clone)]
pub struct GrpcServiceInvoker {
    registry: Arc<TypedGrpcRegistry>,
}

impl GrpcServiceInvoker {
    /// Creates an invoker backed by `registry`.
    #[must_use]
    pub fn new(registry: Arc<TypedGrpcRegistry>) -> Self {
        Self { registry }
    }
}

impl OperationInvoker for GrpcServiceInvoker {
    fn invoke<'a>(
        &'a self,
        ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move { dispatch_operation(&self.registry, ctx, &call) })
    }
}

/// [`OutboundGrpcPort`] adapter dispatching into a registry in-process.
#[derive(Debug, Clone)]
pub struct RegistryTransport {
    registry: Arc<TypedGrpcRegistry>,
}

impl RegistryTransport {
    /// Creates a transport backed by `registry`.
    #[must_use]
    pub fn new(registry: Arc<TypedGrpcRegistry>) -> Self {
        Self { registry }
    }
}

impl OutboundGrpcPort for RegistryTransport {
    fn invoke_unary<'a>(
        &'a self,
        ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move { dispatch_operation(&self.registry, ctx, &call) })
    }
}

/// Typed client for one service over any [`OutboundGrpcPort`].
pub struct TypedGrpcClient<S> {
    port: Arc<dyn OutboundGrpcPort>,
    service: PhantomData<S>,
}

impl<S: GrpcService> TypedGrpcClient<S> {
    /// Creates a client calling `S::SERVICE_NAME` through `port`.
    #[must_use]
    pub fn new(port: Arc<dyn OutboundGrpcPort>) -> Self {
        Self { port, service: PhantomData }
    }

    /// Calls one declared-style method on the service.
    ///
    /// # Errors
    ///
    /// Returns the transport [`DomainError`] (including status-mapped
    /// failures from the serving side) when the call fails.
    pub async fn call(
        &self,
        ctx: &CallContext,
        method: &str,
        payload: Vec<u8>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Vec<u8>, DomainError> {
        let call = OperationCall {
            operation: format!("/{}/{}", S::SERVICE_NAME, method),
            payload,
            metadata,
        };
        let output = self.port.invoke_unary(ctx, call).await?;
        Ok(output.payload)
    }

    /// Calls one method with typed request/response codecs.
    ///
    /// The service stays selected by trait (`S`); message types are
    /// carried by the caller-supplied codec closures, so the client
    /// is generic over payload types without a registration-time
    /// codec registry.
    ///
    /// # Errors
    ///
    /// Returns the encode error, the transport [`DomainError`]
    /// (including status-mapped failures from the serving side), or
    /// the decode error.
    pub async fn call_encoded<Req, Res>(
        &self,
        ctx: &CallContext,
        method: &str,
        request: &Req,
        metadata: BTreeMap<String, String>,
        encode: &(dyn Fn(&Req) -> Result<Vec<u8>, DomainError> + Send + Sync),
        decode: &(dyn Fn(&[u8]) -> Result<Res, DomainError> + Send + Sync),
    ) -> Result<Res, DomainError> {
        let payload = encode(request)?;
        let bytes = self.call(ctx, method, payload, metadata).await?;
        decode(&bytes)
    }
}

impl<S> Clone for TypedGrpcClient<S> {
    fn clone(&self) -> Self {
        Self { port: Arc::clone(&self.port), service: PhantomData }
    }
}

impl<S> std::fmt::Debug for TypedGrpcClient<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TypedGrpcClient").finish_non_exhaustive()
    }
}

/// Name → port registry for typed clients (consumer-owned resolution).
#[derive(Default, Clone)]
pub struct GrpcClientRegistry {
    clients: BTreeMap<String, Arc<dyn OutboundGrpcPort>>,
}

impl std::fmt::Debug for GrpcClientRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrpcClientRegistry")
            .field("clients", &self.clients.len())
            .finish_non_exhaustive()
    }
}

impl GrpcClientRegistry {
    /// Creates an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `port` under `name`, replacing any previous entry.
    pub fn register(
        &mut self,
        name: impl Into<String>,
        port: Arc<dyn OutboundGrpcPort>,
    ) -> &mut Self {
        self.clients.insert(name.into(), port);
        self
    }

    /// Resolves a registered port by name.
    ///
    /// # Errors
    ///
    /// Returns [`GrpcStatus::Unavailable`] for unknown names.
    pub fn get(&self, name: &str) -> Result<Arc<dyn OutboundGrpcPort>, GrpcStatus> {
        self.clients.get(name).cloned().ok_or(GrpcStatus::Unavailable)
    }

    /// Calls `method` on service `S` through the port registered as `name`.
    ///
    /// # Errors
    ///
    /// Returns [`GrpcStatus::Unavailable`] mapped to [`DomainError`]
    /// for unknown names, or the call's transport error.
    pub async fn typed_call<S: GrpcService>(
        &self,
        name: &str,
        ctx: &CallContext,
        method: &str,
        payload: Vec<u8>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Vec<u8>, DomainError> {
        let port = self.get(name).map_err(DomainError::from)?;
        TypedGrpcClient::<S>::new(port).call(ctx, method, payload, metadata).await
    }
}
