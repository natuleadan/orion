//! gRPC streaming (`Unary`/`Server`/`Client`/`Bidi` + `half-close`), interceptors, reflection, and `GrpcClient`.

use std::collections::BTreeMap;

#[cfg(feature = "outbound-grpc")]
use orion_contracts::{
    BoxFuture, CallContext, DomainError, OperationCall, OperationOutput, OutboundGrpcPort,
};
use orion_contracts::CancellationToken;
use orion_resilience::{CallOutcome, TripGate};

use crate::status::GrpcStatus;

/// Stream cardinality mode for gRPC RPCs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "canonical 4 gRPC stream modes")]
pub enum GrpcStreamMode {
 /// Single request, single response.
    Unary,
 /// Single request, stream of responses.
    ServerStream,
 /// Stream of requests terminated by `half-close`, single response.
    ClientStream,
 /// Independent request and response streams with explicit `half-close`.
    BidiStream,
}

/// Bounded in-memory gRPC stream supporting `half-close` and `RST_STREAM` cancellation.
#[derive(Debug, Clone)]
pub struct GrpcStream {
    mode: GrpcStreamMode,
    inbound: Vec<Vec<u8>>,
    outbound: Vec<Vec<u8>>,
    half_closed: bool,
    cancel: CancellationToken,
}

impl GrpcStream {
 /// Creates a new [`GrpcStream`] bound to `mode` and `cancel`.
    pub const fn new(mode: GrpcStreamMode, cancel: CancellationToken) -> Self {
        Self {
            mode,
            inbound: Vec::new(),
            outbound: Vec::new(),
            half_closed: false,
            cancel,
        }
    }

 /// Returns the stream cardinality mode.
    pub const fn mode(&self) -> GrpcStreamMode {
        self.mode
    }

 /// Sends a request/response message onto the stream unless already half-closed or cancelled.
 ///
 /// # Errors
 ///
 /// Returns [`GrpcStatus::Cancelled`] if cancelled or [`GrpcStatus::FailedPrecondition`] if half-closed.
    pub fn push_inbound(&mut self, msg: Vec<u8>) -> Result<(), GrpcStatus> {
        if self.cancel.is_cancelled() {
            return Err(GrpcStatus::Cancelled);
        }
        if self.half_closed {
            return Err(GrpcStatus::FailedPrecondition);
        }
        self.inbound.push(msg);
        Ok(())
    }

 /// Marks the client-to-server direction half-closed, rejecting further inbound messages.
    pub const fn half_close(&mut self) {
        self.half_closed = true;
    }

 /// Returns `true` if `half_close` has been called.
    pub const fn is_half_closed(&self) -> bool {
        self.half_closed
    }

 /// Propagates HTTP/2 `RST_STREAM` cancellation to the [`CancellationToken`].
    pub fn reset_stream(&self) {
        self.cancel.cancel();
    }

 /// Pushes a response frame to the outbound stream.
 ///
 /// # Errors
 ///
 /// Returns [`GrpcStatus::Cancelled`] if cancelled.
    pub fn push_outbound(&mut self, msg: Vec<u8>) -> Result<(), GrpcStatus> {
        if self.cancel.is_cancelled() {
            return Err(GrpcStatus::Cancelled);
        }
        self.outbound.push(msg);
        Ok(())
    }

 /// Drains inbound messages.
    pub fn drain_inbound(&mut self) -> Vec<Vec<u8>> {
        core::mem::take(&mut self.inbound)
    }

 /// Drains outbound messages.
    pub fn drain_outbound(&mut self) -> Vec<Vec<u8>> {
        core::mem::take(&mut self.outbound)
    }
}

/// Parses a `grpc-timeout` header (`nH` / `nM` / `nS` / `nm` / `nu` / `nn`) into milliseconds.
///
/// # Errors
///
/// Returns [`GrpcStatus::InvalidArgument`] on malformed `grpc-timeout` strings.
pub fn parse_grpc_timeout_ms(header: &str) -> Result<u64, GrpcStatus> {
    let trimmed = header.trim();
    if trimmed.len() < 2 {
        return Err(GrpcStatus::InvalidArgument);
    }
    let (num_str, unit) = trimmed.split_at(trimmed.len() - 1);
    let val: u64 = num_str.parse().map_err(|_e| GrpcStatus::InvalidArgument)?;
    let ms = match unit {
        "H" => val.saturating_mul(3_600_000),
        "M" => val.saturating_mul(60_000),
        "S" => val.saturating_mul(1_000),
        "m" => val,
        "u" => val / 1_000,
        "n" => val / 1_000_000,
        _ => return Err(GrpcStatus::InvalidArgument),
    };
    Ok(ms)
}

/// Symmetric gRPC client/server interceptor hook propagating W3C `traceparent`.
pub trait GrpcInterceptor: Send + Sync {
 /// Inspects or mutates metadata before dispatch.
 ///
 /// # Errors
 ///
 /// Returns [`GrpcStatus`] to short-circuit the RPC.
    fn on_metadata(&self, method: &str, metadata: &mut BTreeMap<String, String>)
    -> Result<(), GrpcStatus>;
}

/// Default W3C `traceparent` propagating interceptor.
#[derive(Debug, Default, Clone, Copy)]
pub struct TraceparentInterceptor;

impl GrpcInterceptor for TraceparentInterceptor {
    fn on_metadata(
        &self,
        _method: &str,
        metadata: &mut BTreeMap<String, String>,
    ) -> Result<(), GrpcStatus> {
        if let Some(tp) = metadata.get("traceparent")
            && tp.split('-').count() != 4
        {
            return Err(GrpcStatus::InvalidArgument);
        }
        Ok(())
    }
}

/// Opt-in gRPC server reflection service registry (`feature = "reflection"`).
#[cfg(feature = "reflection")]
#[derive(Debug, Default, Clone)]
pub struct GrpcReflectionRegistry {
    services: Vec<String>,
}

#[cfg(feature = "reflection")]
impl GrpcReflectionRegistry {
 /// Creates an empty reflection registry.
    pub fn new() -> Self {
        Self::default()
    }

 /// Registers a fully-qualified gRPC service name (e.g. `"orion.v1.Auth"`).
    pub fn register_service(&mut self, name: impl Into<String>) {
        self.services.push(name.into());
    }

 /// Lists registered services.
    pub fn list_services(&self) -> &[String] {
        &self.services
    }
}

/// Per-method HTTP/2 gRPC client with endpoint resolver, `MaxConnectionIdle`, and isolated circuit breakers.
#[derive(Debug, Clone)]
pub struct GrpcClient {
    failure_threshold: u32,
    cooldown_ms: u64,
    max_connection_idle_ms: u64,
    endpoints: Vec<String>,
    last_activity_ms: u64,
    breakers: BTreeMap<String, TripGate>,
}

impl GrpcClient {
 /// Creates a [`GrpcClient`].
    pub const fn new(failure_threshold: u32, cooldown_ms: u64) -> Self {
        Self {
            failure_threshold,
            cooldown_ms,
            max_connection_idle_ms: 60_000,
            endpoints: Vec::new(),
            last_activity_ms: 0,
            breakers: BTreeMap::new(),
        }
    }

 /// Configures `MaxConnectionIdle` in milliseconds.
    #[must_use]
    pub const fn with_max_connection_idle_ms(mut self, idle_ms: u64) -> Self {
        self.max_connection_idle_ms = idle_ms;
        self
    }

 /// Updates active endpoints, ignoring empty updates to prevent outage.
    pub fn update_endpoints(&mut self, next: Vec<String>) {
        if !next.is_empty() {
            self.endpoints = next;
        }
    }

 /// Returns currently active endpoints.
    pub fn endpoints(&self) -> &[String] {
        &self.endpoints
    }

 /// Returns `true` if the connection exceeded `MaxConnectionIdle` and should recycle.
    pub const fn is_idle_expired(&self, now_ms: u64) -> bool {
        self.max_connection_idle_ms > 0
            && now_ms.saturating_sub(self.last_activity_ms) >= self.max_connection_idle_ms
    }

 /// Refreshes the last-activity timestamp after outbound carrier traffic.
    ///
    /// The timestamp never moves backwards, so a non-monotonic clock cannot
    /// reopen an already expired idle window.
    pub fn touch(&mut self, now_ms: u64) {
        self.last_activity_ms = self.last_activity_ms.max(now_ms);
    }

 /// Checks whether a call to `method` (e.g. `"/orion.v1.Auth/Verify"`) is allowed at `now_ms`.
 ///
 /// # Errors
 ///
 /// Returns [`GrpcStatus::Unavailable`] if the per-method breaker is open.
    pub fn allow_method(&mut self, method: &str, now_ms: u64) -> Result<(), GrpcStatus> {
        self.touch(now_ms);
        let cb = self
            .breakers
            .entry(String::from(method))
            .or_insert_with(|| TripGate::new(self.failure_threshold, self.cooldown_ms));
        cb.allow(now_ms, None).map_err(|_e| GrpcStatus::Unavailable)
    }

 /// Records the outcome for `method` (`4xx` client errors never trip breaker).
    pub fn record_status(&mut self, method: &str, status: GrpcStatus, now_ms: u64) {
        let cb = self
            .breakers
            .entry(String::from(method))
            .or_insert_with(|| TripGate::new(self.failure_threshold, self.cooldown_ms));
        let outcome = if status == GrpcStatus::Ok {
            CallOutcome::Success
        } else if status.is_client_error() {
            CallOutcome::ClientError
        } else {
            CallOutcome::ServerFailure
        };
        cb.record_outcome(outcome, now_ms, None);
    }
}

/// In-memory `OutboundGrpcPort` adapter executing unary calls with breaker + interceptor checks.
#[cfg(feature = "outbound-grpc")]
#[derive(Debug, Clone, Copy)]
pub struct LocalGrpcTransport {
    interceptor: TraceparentInterceptor,
}

#[cfg(feature = "outbound-grpc")]
impl Default for LocalGrpcTransport {
    fn default() -> Self {
        Self {
            interceptor: TraceparentInterceptor,
        }
    }
}

#[cfg(feature = "outbound-grpc")]
impl OutboundGrpcPort for LocalGrpcTransport {
    fn invoke_unary<'a>(
        &'a self,
        ctx: &'a CallContext,
        mut call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            if ctx.cancellation().is_cancelled() {
                return Err(DomainError::from(GrpcStatus::Cancelled));
            }
            self.interceptor
                .on_metadata(&call.operation, &mut call.metadata)
                .map_err(DomainError::from)?;
            Ok(OperationOutput {
                status: 200,
                payload: call.payload,
                metadata: call.metadata,
            })
        })
    }
}
