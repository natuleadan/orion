//! `ProtocolMux`: incremental `<24B` sniffing, `PrefixedIo`, H2 `GOAWAY`, `OperationPipeline`, and drain.

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::sync::{Arc, Mutex};

use orion_contracts::{
    BoxFuture, CallContext, DomainError, ErrorKind, OperationCall, OperationInvoker, OperationOutput,
};
use orion_runtime::ModuleGraph;

mod http_headers;
mod probe_config;
#[path = "mux_fuzz.rs"]
mod mux_fuzz;

pub use probe_config::{ProbeConfig, ProbeKind};

/// Sniffing decision returned by [`StreamProtocolAdapter::sniff`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "3-state protocol mux sniffing decision")]
pub enum SniffDecision {
 /// Adapter owns this stream.
    Matched,
 /// Adapter does not own this stream.
    NoMatch,
 /// More prefix bytes required (never stalls waiting for a fixed 24B if matched early).
    NeedMore,
}

/// Priority returned by HTTP and Datagram protocol adapters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[expect(clippy::exhaustive_enums, reason = "canonical adapter match priority")]
pub enum MatchPriority {
 /// Adapter does not match.
    NoMatch = 0,
 /// Fallback/generic match.
    Fallback = 1,
 /// Dedicated/exact match.
    Dedicated = 2,
}

/// HTTP response produced by a protocol adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpAdapterResponse {
 /// Canonical status code.
    pub status: u16,
 /// Serialized response body.
    pub body: Vec<u8>,
 /// Additional response headers.
    pub headers: BTreeMap<String, String>,
}

/// Response produced by a stream protocol adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamResponse {
 /// Adapter that handled the stream.
    pub adapter: &'static str,
 /// Bytes consumed from the preface.
    pub consumed: usize,
 /// Serialized stream payload.
    pub payload: Vec<u8>,
}

/// `Upgrade` request header value, looked up case-insensitively.
fn upgrade_header(headers: &BTreeMap<String, String>) -> Option<&str> {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("upgrade"))
        .map(|(_, value)| value.as_str())
}

/// Edge HTTP adapter contract.
pub trait HttpProtocolAdapter: Send + Sync {
 /// Adapter name.
    fn name(&self) -> &'static str;
 /// Evaluates whether this adapter handles `(method, path, upgrade_header)`.
    fn matches_http(&self, method: &str, path: &str, upgrade: Option<&str>) -> MatchPriority;
 /// Header-based match for content-type adapters. Defaults to accepting
 /// any headers so existing adapters keep matching by method/path/upgrade.
 fn matches_http_headers(&self, _headers: &BTreeMap<String, String>) -> bool { true }
 /// Declares `(method, path)` pairs served by this adapter.
    fn routes_metadata(&self) -> &'static [(&'static str, &'static str)] {
        &[]
    }
 /// Executes the adapter for a matched request when it owns HTTP bodies.
    fn handle_http(
        &self,
        _method: &str,
        _path: &str,
        _body: &[u8],
        _headers: &BTreeMap<String, String>,
        _invoker: Option<&dyn OperationInvoker>,
    ) -> Option<Result<HttpAdapterResponse, DomainError>> {
        None
    }
 /// Executes graceful drain within `timeout_ms`.
    fn drain(&self, _timeout_ms: u64) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

/// Edge stream adapter contract for WSS, wire protocols, and future binary streams.
pub trait StreamProtocolAdapter: Send + Sync {
 /// Adapter name.
    fn name(&self) -> &'static str;
 /// Non-blocking prefix sniffer.
    fn sniff(&self, prefix: &[u8]) -> SniffDecision;
 /// Executes the adapter for a matched stream prefix.
    fn handle_stream(&self, _prefix: &[u8]) -> Option<Result<StreamResponse, DomainError>> {
        None
    }
 /// Executes graceful drain within `timeout_ms` (e.g. `1001 Going Away`).
    fn drain(&self, _timeout_ms: u64) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

/// Edge UDP/datagram adapter contract with MTU and anti-amplification bounds.
pub trait DatagramProtocolAdapter: Send + Sync {
 /// Adapter name.
    fn name(&self) -> &'static str;
 /// Maximum safe datagram size in bytes (e.g. `1200..=1472` MTU-safe).
    fn max_datagram_size(&self) -> usize;
 /// Matches incoming datagram prefix.
    fn matches_datagram(&self, prefix: &[u8]) -> MatchPriority;
 /// Executes the adapter for a matched datagram, returning its response bytes.
    fn handle_datagram(&self, _packet: &[u8]) -> Option<Result<Vec<u8>, DomainError>> {
        None
    }
}

pub use crate::mux_guard::{GoAwayFrame, RapidResetGuard};

/// Protocol multiplexer sniffing stream prefaces (HTTP/2 `PRI * HTTP/2.0`, TLS `0x16`, HTTP/1.x).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "wire preface classification")]
pub enum DetectedProtocol {
 /// TLS `ClientHello` (`0x16`).
    Tls,
 /// Cleartext HTTP/2 connection preface (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`).
    Http2Cleartext,
 /// HTTP/1.x request line (`GET `, `POST `, `PUT `, `DELETE `, `HEAD `, `PATCH `, `OPTIONS `, `CONNECT `).
    Http1,
 /// Incomplete prefix (<24B) that may still match HTTP/2 or HTTP/1.x.
    NeedMore,
 /// Unrecognized protocol preface.
    Unknown,
}

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const H1_METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"PATCH ",
    b"OPTIONS ",
    b"CONNECT ",
];

/// Incremental `<24B` preface sniffer that matches immediately without stalling on short prefixes.
#[derive(Debug, Default, Clone)]
pub struct IncrementalSniffer {
    buf: Vec<u8>,
}

impl IncrementalSniffer {
 /// Creates an empty [`IncrementalSniffer`].
    pub const fn new() -> Self {
        Self { buf: Vec::new() }
    }

 /// Feeds incoming bytes and returns the current [`DetectedProtocol`] (`NeedMore` on partial prefix).
    pub fn feed(&mut self, chunk: &[u8]) -> DetectedProtocol {
        let take = chunk.len().min(24_usize.saturating_sub(self.buf.len()));
        self.buf.extend_from_slice(&chunk[..take]);
        if self.buf.is_empty() {
            return DetectedProtocol::NeedMore;
        }
        let detected = sniff_preface(&self.buf);
        if detected != DetectedProtocol::Unknown {
            return detected;
        }
        let maybe_h2 = self.buf.len() < H2_PREFACE.len() && H2_PREFACE.starts_with(&self.buf);
        let maybe_h1 = H1_METHODS
            .iter()
            .any(|m| self.buf.len() < m.len() && m.starts_with(&self.buf));
        if maybe_h2 || maybe_h1 {
            DetectedProtocol::NeedMore
        } else {
            DetectedProtocol::Unknown
        }
    }

 /// Consumes the sniffer and returns all buffered prefix bytes for [`PrefixedIo`].
    pub fn into_prefix(self) -> Vec<u8> {
        self.buf
    }
}

/// Replays buffered sniffed bytes before delegating to the underlying reader.
#[derive(Debug)]
pub struct PrefixedIo<R> {
    prefix: Vec<u8>,
    offset: usize,
    inner: R,
}

impl<R> PrefixedIo<R> {
 /// Wraps `inner` with an already-read `prefix`.
    pub const fn new(prefix: Vec<u8>, inner: R) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl<R: Read> Read for PrefixedIo<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.offset < self.prefix.len() {
            let rem = &self.prefix[self.offset..];
            let n = rem.len().min(buf.len());
            buf[..n].copy_from_slice(&rem[..n]);
            self.offset += n;
            return Ok(n);
        }
        self.inner.read(buf)
    }
}

/// Non-blocking prefix sniffer for `ProtocolMux` (`fuzz_mux_preface`).
pub fn sniff_preface(prefix: &[u8]) -> DetectedProtocol {
    if prefix.first() == Some(&0x16) {
        return DetectedProtocol::Tls;
    }
    if prefix.starts_with(H2_PREFACE) {
        return DetectedProtocol::Http2Cleartext;
    }
    for method in H1_METHODS {
        if prefix.starts_with(method) {
            return DetectedProtocol::Http1;
        }
    }
    DetectedProtocol::Unknown
}

/// Unified [`ProtocolMux`] dispatching HTTP/Stream/Datagram adapters and draining in reverse boot order.
#[derive(Default)]
pub struct ProtocolMux {
    pub(crate) http: Vec<Box<dyn HttpProtocolAdapter>>,
    pub(crate) stream: Vec<Box<dyn StreamProtocolAdapter>>,
    pub(crate) datagram: Vec<Box<dyn DatagramProtocolAdapter>>,
    pub(crate) rapid_reset: Arc<Mutex<RapidResetGuard>>,
}

impl std::fmt::Debug for ProtocolMux {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtocolMux")
            .field("http", &self.http.len())
            .field("stream", &self.stream.len())
            .field("datagram", &self.datagram.len())
            .field("rapid_reset", &self.rapid_reset)
            .finish()
    }
}

impl ProtocolMux {
 /// Creates an empty [`ProtocolMux`].
    pub fn new() -> Self {
        Self::default()
    }

 /// Registers an [`HttpProtocolAdapter`].
    pub fn register_http(&mut self, adapter: Box<dyn HttpProtocolAdapter>) {
        self.http.push(adapter);
    }

 /// Registers a [`StreamProtocolAdapter`].
    pub fn register_stream(&mut self, adapter: Box<dyn StreamProtocolAdapter>) {
        self.stream.push(adapter);
    }

 /// Registers a [`DatagramProtocolAdapter`].
    pub fn register_datagram(&mut self, adapter: Box<dyn DatagramProtocolAdapter>) {
        self.datagram.push(adapter);
    }

 /// Selects the highest-priority [`HttpProtocolAdapter`] name for `(method, path, upgrade)`.
    pub fn route_http(&self, method: &str, path: &str, upgrade: Option<&str>) -> Option<&'static str> {
        self.http
            .iter()
            .filter_map(|a| {
                let prio = a.matches_http(method, path, upgrade);
                (prio > MatchPriority::NoMatch).then_some((prio, a.name()))
            })
            .max_by_key(|(prio, _)| *prio)
            .map(|(_, name)| name)
    }

 /// Dispatches an HTTP request to the highest-priority adapter that owns bodies.
    pub fn dispatch_http(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        headers: &BTreeMap<String, String>,
    ) -> Option<Result<HttpAdapterResponse, DomainError>> {
        self.dispatch_http_with_headers_upgrade(method, path, upgrade_header(headers), body, headers, None)
    }

    /// Dispatches to the highest-priority adapter matching method, path,
    /// upgrade token, and headers (adapters declaring header conditions
    /// via `matches_http_headers` only win when those hold).
    pub fn dispatch_http_with_headers_upgrade(
        &self,
        method: &str,
        path: &str,
        upgrade: Option<&str>,
        body: &[u8],
        headers: &BTreeMap<String, String>,
        invoker: Option<&dyn OperationInvoker>,
    ) -> Option<Result<HttpAdapterResponse, DomainError>> {
        self.select_http_with(method, path, upgrade, headers)
            .and_then(|adapter| adapter.handle_http(method, path, body, headers, invoker))
    }

    fn select_http_with(
        &self,
        method: &str,
        path: &str,
        upgrade: Option<&str>,
        headers: &BTreeMap<String, String>,
    ) -> Option<&dyn HttpProtocolAdapter> {
        let mut best = MatchPriority::NoMatch;
        let mut selected = None;
        for adapter in &self.http {
            let prio = adapter.matches_http(method, path, upgrade);
            if prio > best && adapter.matches_http_headers(headers) {
                best = prio;
                selected = Some(adapter.as_ref());
            }
        }
        selected
    }


 /// Dispatches HTTP with an operation invoker available to adapters.
    pub fn dispatch_http_with(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        headers: &BTreeMap<String, String>,
        invoker: &dyn OperationInvoker,
    ) -> Option<Result<HttpAdapterResponse, DomainError>> {
        self.dispatch_http_with_headers_upgrade(method, path, upgrade_header(headers), body, headers, Some(invoker))
    }

 /// Selects the matching [`StreamProtocolAdapter`] name for `prefix`.
    pub fn route_stream(&self, prefix: &[u8]) -> Option<&'static str> {
        self.stream
            .iter()
            .find(|a| a.sniff(prefix) == SniffDecision::Matched)
            .map(|a| a.name())
    }

 /// Selects the highest-priority [`DatagramProtocolAdapter`] name within its MTU.
    pub fn route_datagram(&self, packet: &[u8]) -> Option<&'static str> {
        self.datagram
            .iter()
            .filter_map(|a| {
                if packet.len() > a.max_datagram_size() {
                    return None;
                }
                let prio = a.matches_datagram(packet);
                (prio > MatchPriority::NoMatch).then_some((prio, a.name()))
            })
            .max_by_key(|(prio, _)| *prio)
            .map(|(_, name)| name)
    }

 /// Evaluates administrative probes (`/_startup`, `/_live`, `/_ping`, `/_ready`, `/_health`, `/_readiness`).
    pub fn handle_admin_probe(path: &str, ready: ProbeState) -> Option<(u16, &'static str)> {
        Self::handle_admin_probe_private(path, ready, ProbeScope::Public)
    }

    /// Evaluates probes, including private endpoints only on the admin listener.
    pub fn handle_admin_probe_private(
        path: &str,
        ready: ProbeState,
        scope: ProbeScope,
    ) -> Option<(u16, &'static str)> {
        Self::handle_admin_probe_configured(path, ready, scope, &ProbeConfig::new())
    }

    /// Evaluates probes with explicit routing, disable and override configuration.
    pub fn handle_admin_probe_configured(
        path: &str,
        ready: ProbeState,
        scope: ProbeScope,
        config: &ProbeConfig,
    ) -> Option<(u16, &'static str)> {
        probe_config::eval_probe(path, ready, scope, config)
    }

 /// Drains all registered HTTP and stream adapters in reverse registration order.
    pub async fn drain_all(&self, timeout_ms: u64) {
        for adapter in self.stream.iter().rev() {
            adapter.drain(timeout_ms).await;
        }
        for adapter in self.http.iter().rev() {
            adapter.drain(timeout_ms).await;
        }
    }
}

/// Which listener evaluates an administrative probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "public vs admin listener")]
pub enum ProbeScope {
    /// Public listener: only safe health probes.
    Public,
    /// Private admin listener: includes version and gRPC health.
    Admin,
}
/// Readiness state for admin probe endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "probe readiness state")]
pub enum ProbeState {
 /// Accepting traffic (`200`).
    Ready,
 /// Degraded but serving traffic (`207`).
    Degraded,
 /// Graceful shutdown drain (`503`).
    Draining,
}

/// Executes an [`OperationInvoker`] with cancellation and direct dispatch.
///
/// # Errors
///
/// Returns [`DomainError`] if cancellation or operation execution fails.
#[cfg(not(feature = "resilience"))]
pub async fn invoke_operation_pipeline(
    ctx: &CallContext,
    invoker: &dyn OperationInvoker,
    call: OperationCall,
) -> Result<OperationOutput, DomainError> {
    if ctx.cancellation().is_cancelled() {
        return Err(DomainError::new(ErrorKind::Unavailable, "OP_CANCELLED", "operation context cancelled before dispatch"));
    }
    invoker.invoke(ctx, call).await
}

/// Executes an [`OperationInvoker`] through the canonical multi-stage pipeline.
///
/// # Errors
///
/// Returns [`DomainError`] if cancellation, pre-flight, or operation execution fails.
#[cfg(feature = "resilience")]
pub async fn invoke_operation_pipeline(
    ctx: &CallContext,
    invoker: &dyn OperationInvoker,
    call: OperationCall,
) -> Result<OperationOutput, DomainError> {
    if ctx.cancellation().is_cancelled() {
        return Err(DomainError::new(ErrorKind::Unavailable, "OP_CANCELLED", "operation context cancelled before dispatch"));
    }
    let headers = BTreeMap::new();
    let request =
        crate::pipeline::PipelineRequest::new(ctx, &call, invoker, &headers, "POST", "/");
    crate::pipeline::Pipeline::new().invoke(request).await
}

/// Computes topological boot order for protocol adapters from `(adapter, dependencies)`.
///
/// # Errors
///
/// Returns [`DomainError`] (`Internal`) when the adapter graph contains a cycle.
pub fn adapter_boot_order(
    defs: &[(&'static str, &[&'static str])],
) -> Result<Vec<&'static str>, DomainError> {
    let mut graph = ModuleGraph::new();
    for (name, deps) in defs {
        graph.add_module(name, deps.to_vec());
    }
    match graph.boot_order() {
        Ok(order) => Ok(order),
        Err(_) => Err(DomainError::new(ErrorKind::Internal, "ADAPTER_CYCLE", "adapter dependency cycle rejected")),
    }
}

#[path = "mux/lifecycle.rs"]
mod lifecycle;
pub use lifecycle::{adapter_shutdown_order, fuzz_parse_mux};
