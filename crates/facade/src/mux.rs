//! `ProtocolMux`: incremental `<24B` sniffing, `PrefixedIo`, H2 `GOAWAY`, `OperationPipeline`, and drain.

use std::collections::BTreeMap;
use std::io::{self, Read};

use orion_contracts::{
    BoxFuture, CallContext, DomainError, ErrorKind, OperationCall, OperationInvoker,
    OperationOutput,
};
use orion_runtime::ModuleGraph;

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

/// Edge HTTP adapter contract.
pub trait HttpProtocolAdapter: Send + Sync {
    /// Adapter name.
    fn name(&self) -> &'static str;
    /// Evaluates whether this adapter handles `(method, path, upgrade_header)`.
    fn matches_http(&self, method: &str, path: &str, upgrade: Option<&str>) -> MatchPriority;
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
}

/// HTTP/2 `GOAWAY` frame emitted when `RapidResetGuard` trips (`ENHANCE_YOUR_CALM = 0x0b`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GoAwayFrame {
    /// Last processed stream identifier.
    pub last_stream_id: u32,
    /// HTTP/2 error code (`0x0b` = `ENHANCE_YOUR_CALM`).
    pub error_code: u32,
}

/// HTTP/2 `Rapid Reset` (CVE-2023-44487) per-connection burst guard emitting `GOAWAY ENHANCE_YOUR_CALM`.
#[derive(Debug, Clone, Copy)]
pub struct RapidResetGuard {
    max_resets_per_window: u32,
    window_ms: u64,
    window_start_ms: u64,
    resets: u32,
}

impl RapidResetGuard {
    /// Creates a [`RapidResetGuard`].
    pub const fn new(max_resets_per_window: u32, window_ms: u64) -> Self {
        Self {
            max_resets_per_window,
            window_ms,
            window_start_ms: 0,
            resets: 0,
        }
    }

    /// Records an `RST_STREAM` frame at `now_ms`, returning `Err(GoAwayFrame)` when burst trips.
    ///
    /// # Errors
    ///
    /// Returns [`GoAwayFrame`] with `error_code = 0x0b` (`ENHANCE_YOUR_CALM`) when exceeded.
    pub const fn record_reset_or_goaway(
        &mut self,
        now_ms: u64,
        last_stream_id: u32,
    ) -> Result<(), GoAwayFrame> {
        if now_ms.saturating_sub(self.window_start_ms) >= self.window_ms {
            self.window_start_ms = now_ms;
            self.resets = 0;
        }
        self.resets += 1;
        if self.resets > self.max_resets_per_window {
            return Err(GoAwayFrame {
                last_stream_id,
                error_code: 0x0b,
            });
        }
        Ok(())
    }

    /// Records an `RST_STREAM` frame at `now_ms`, returning [`DomainError`] (`RateLimited`) on trip.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`RateLimited`) when reset storm threshold is exceeded.
    pub const fn record_reset(&mut self, now_ms: u64) -> Result<(), DomainError> {
        if self.record_reset_or_goaway(now_ms, 0).is_err() {
            return Err(DomainError::new(
                ErrorKind::RateLimited,
                "H2_RAPID_RESET",
                "excessive HTTP/2 stream resets rejected",
            ));
        }
        Ok(())
    }
}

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

/// Per-IP UDP anti-amplification quota.
#[derive(Debug, Default)]
pub struct UdpAntiAmplificationGuard {
    rx_bytes: BTreeMap<String, u64>,
    tx_bytes: BTreeMap<String, u64>,
    max_factor: u64,
}

impl UdpAntiAmplificationGuard {
    /// Creates a [`UdpAntiAmplificationGuard`] enforcing `tx <= rx * max_factor` before address validation.
    pub fn new(max_factor: u64) -> Self {
        Self {
            rx_bytes: BTreeMap::new(),
            tx_bytes: BTreeMap::new(),
            max_factor: max_factor.max(1),
        }
    }

    /// Records `bytes` received from `peer_ip`.
    pub fn record_rx(&mut self, peer_ip: &str, bytes: u64) {
        let entry = self.rx_bytes.entry(String::from(peer_ip)).or_insert(0);
        *entry = entry.saturating_add(bytes);
    }

    /// Checks and records `bytes` sent to `peer_ip`, rejecting amplification exceeding `max_factor`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`RateLimited`) if outbound bytes would exceed `rx * max_factor`.
    pub fn try_tx(&mut self, peer_ip: &str, bytes: u64) -> Result<(), DomainError> {
        let rx = *self.rx_bytes.get(peer_ip).unwrap_or(&0);
        let tx = *self.tx_bytes.get(peer_ip).unwrap_or(&0);
        let cap = rx.saturating_mul(self.max_factor);
        if tx.saturating_add(bytes) > cap {
            return Err(DomainError::new(
                ErrorKind::RateLimited,
                "UDP_ANTI_AMPLIFICATION",
                "udp response exceeds anti-amplification budget",
            ));
        }
        self.tx_bytes.insert(String::from(peer_ip), tx + bytes);
        Ok(())
    }
}

/// Unified [`ProtocolMux`] dispatching HTTP/Stream/Datagram adapters and draining in reverse boot order.
#[derive(Default)]
pub struct ProtocolMux {
    http: Vec<Box<dyn HttpProtocolAdapter>>,
    stream: Vec<Box<dyn StreamProtocolAdapter>>,
    datagram: Vec<Box<dyn DatagramProtocolAdapter>>,
}

impl std::fmt::Debug for ProtocolMux {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtocolMux")
            .field("http", &self.http.len())
            .field("stream", &self.stream.len())
            .field("datagram", &self.datagram.len())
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

    /// Evaluates administrative probes (`/_startup`, `/_live`, `/_ready`, `/_health`).
    pub fn handle_admin_probe(path: &str, ready: ProbeState) -> Option<(u16, &'static str)> {
        match path {
            "/_startup" | "/_live" => Some((200, "ok")),
            "/_ready" | "/_health" => Some(match ready {
                ProbeState::Ready => (200, "ready"),
                ProbeState::Draining => (503, "draining"),
            }),
            _ => None,
        }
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

/// Readiness state for admin probe endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "binary probe readiness state")]
pub enum ProbeState {
    /// Accepting traffic (`200`).
    Ready,
    /// Graceful shutdown drain (`503`).
    Draining,
}

/// Executes an [`OperationInvoker`] through the canonical multi-stage pipeline.
///
/// # Errors
///
/// Returns [`DomainError`] if cancellation, pre-flight, or operation execution fails.
pub async fn invoke_operation_pipeline(
    ctx: &CallContext,
    invoker: &dyn OperationInvoker,
    call: OperationCall,
) -> Result<OperationOutput, DomainError> {
    if ctx.cancellation().is_cancelled() {
        return Err(DomainError::new(
            ErrorKind::Unavailable,
            "OP_CANCELLED",
            "operation context cancelled before dispatch",
        ));
    }
    invoker.invoke(ctx, call).await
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
        Err(_) => Err(DomainError::new(
            ErrorKind::Internal,
            "ADAPTER_CYCLE",
            "adapter dependency cycle rejected",
        )),
    }
}

/// Computes unified adapter shutdown (drain) order: strict reverse of boot order.
///
/// # Errors
///
/// Returns [`DomainError`] (`Internal`) when the adapter graph contains a cycle.
pub fn adapter_shutdown_order(
    defs: &[(&'static str, &[&'static str])],
) -> Result<Vec<&'static str>, DomainError> {
    let mut order = adapter_boot_order(defs)?;
    order.reverse();
    Ok(order)
}

/// Fuzz-target entry helper for `fuzz_mux_preface`.
pub fn fuzz_parse_mux(data: &[u8]) {
    let mut sniffer = IncrementalSniffer::new();
    for b in data.chunks(3) {
        let _ = sniffer.feed(b);
    }
    let _ = sniff_preface(data);
    let mut rr = RapidResetGuard::new(10, 1_000);
    for (idx, _) in data.iter().enumerate() {
        let _ = rr.record_reset(u64::try_from(idx).unwrap_or(0));
    }
}
