//! Best-effort OTLP/HTTP JSON [`LogSink`] over [`OutboundHttpClient`].
//!
//! Sends OTLP/JSON batches emitted by [`OtlpJsonSpanExporter`](orion_contracts::observe::OtlpJsonSpanExporter)
//! to a collector HTTP endpoint (`POST /v1/traces`) without linking an external
//! telemetry SDK. Transport and server failures increment `failures()` without
//! panicking or propagating to callers, matching the [`LogSink`] contract.
//!
//! [`OutboundHttpClient::fetch_method`] performs synchronous blocking
//! `TcpStream` I/O. Inside a Tokio runtime, [`LogSink::emit`] offloads each
//! export onto the blocking pool under a bounded in-flight cap; outside Tokio
//! it performs the request inline. Callers need not wrap `emit` in another
//! `spawn_blocking` layer.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use orion_contracts::LogSink;

use orion_client::client::{ClientTarget, OutboundHttpClient};

const DEFAULT_TIMEOUT_MS: u64 = 5_000;
const DEFAULT_MAX_RESPONSE_BYTES: u64 = 65_536;
const MAX_IN_FLIGHT_EXPORTS: usize = 16;

/// OTLP/HTTP JSON [`LogSink`] backed by [`OutboundHttpClient`].
#[derive(Clone)]
pub struct OtlpHttpSink {
    client: OutboundHttpClient,
    endpoint_url: String,
    timeout_ms: u64,
    max_response_bytes: u64,
    headers: Vec<(String, String)>,
    failures: Arc<AtomicU64>,
    in_flight: Arc<AtomicUsize>,
}

impl fmt::Debug for OtlpHttpSink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OtlpHttpSink")
            .field("endpoint_url", &self.endpoint_url)
            .field("timeout_ms", &self.timeout_ms)
            .field("failures", &self.failures())
            .finish_non_exhaustive()
    }
}

impl OtlpHttpSink {
    /// Creates an OTLP/HTTP JSON sink targeting `endpoint_url` (for example `http://collector:4318/v1/traces`).
    #[must_use]
    pub fn new(client: OutboundHttpClient, endpoint_url: impl Into<String>) -> Self {
        Self {
            client,
            endpoint_url: endpoint_url.into(),
            timeout_ms: DEFAULT_TIMEOUT_MS,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            headers: Vec::new(),
            failures: Arc::new(AtomicU64::new(0)),
            in_flight: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Overrides the per-request HTTP timeout in milliseconds.
    #[must_use]
    pub const fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }

    /// Overrides the maximum collector response body size in bytes.
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max_response_bytes: u64) -> Self {
        self.max_response_bytes = max_response_bytes;
        self
    }

    /// Appends an outbound HTTP header (for example authorization or tenant routing).
    #[must_use]
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Returns the number of failed export HTTP attempts (transport errors or non-2xx responses).
    #[must_use]
    pub fn failures(&self) -> u64 {
        self.failures.load(Ordering::Relaxed)
    }
}

impl OtlpHttpSink {
    fn emit_blocking(&self, line: &str) {
        let mut req_headers = Vec::with_capacity(self.headers.len() + 1);
        req_headers.push((String::from("content-type"), String::from("application/json")));
        for (name, value) in &self.headers {
            if name.eq_ignore_ascii_case("content-type") {
                continue;
            }
            req_headers.push((name.clone(), value.clone()));
        }
        let target = ClientTarget::Url(self.endpoint_url.clone());
        match self.client.fetch_method(
            &target,
            "POST",
            line.as_bytes(),
            &req_headers,
            self.max_response_bytes,
            self.timeout_ms,
        ) {
            Ok(_) => {}
            Err(_) => {
                self.failures.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

struct InFlightSlot(Arc<AtomicUsize>);

impl Drop for InFlightSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl LogSink for OtlpHttpSink {
    fn emit(&self, line: &str) {
        let mut reserved = self.in_flight.load(Ordering::Acquire);
        loop {
            if reserved >= MAX_IN_FLIGHT_EXPORTS {
                self.failures.fetch_add(1, Ordering::Relaxed);
                return;
            }
            match self.in_flight.compare_exchange_weak(
                reserved,
                reserved + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => reserved = actual,
            }
        }
        let slot = InFlightSlot(Arc::clone(&self.in_flight));
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let sink = self.clone();
            let owned = line.to_owned();
            drop(handle.spawn_blocking(move || {
                let _slot = slot;
                sink.emit_blocking(&owned);
            }));
        } else {
            let _slot = slot;
            self.emit_blocking(line);
        }
    }
}
