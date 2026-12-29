//! Best-effort OTLP/HTTP JSON [`LogSink`] over [`OutboundHttpClient`].
//!
//! Sends OTLP/JSON batches emitted by [`OtlpJsonSpanExporter`](orion_contracts::observe::OtlpJsonSpanExporter)
//! or [`render_otlp_logs_json`](orion_contracts::observe::render_otlp_logs_json)
//! to a collector HTTP endpoint without linking an external telemetry SDK.
//! Supports `Redacted` headers, bounded retries on `429`/`502`/`503`/`504`,
//! `partialSuccess` rejection accounting, and thread-local anti-reentrancy.

use std::cell::Cell;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use orion_client::client::{ClientTarget, OutboundHttpClient};
use orion_contracts::{LogSink, Redacted};

use super::otlp_http_config::{
    OtlpHttpConfig, parse_partial_success_rejected, parse_retry_after_secs,
};

const DEFAULT_TIMEOUT_MS: u64 = 5_000;
const DEFAULT_MAX_RESPONSE_BYTES: u64 = 65_536;
const MAX_IN_FLIGHT_EXPORTS: usize = 16;

thread_local! {
    static EXPORT_IN_PROGRESS: Cell<bool> = const { Cell::new(false) };
}

/// RAII thread-local scope preventing recursive telemetry export loops.
#[derive(Debug)]
pub struct TelemetryExportScope {
    entered: bool,
}

impl TelemetryExportScope {
    /// Attempts to enter the export scope on the current thread.
    ///
    /// Returns `None` if an export is already active on this thread (re-entrant call).
    #[must_use]
    pub fn try_enter() -> Option<Self> {
        EXPORT_IN_PROGRESS.with(|flag| {
            if flag.get() {
                None
            } else {
                flag.set(true);
                Some(Self { entered: true })
            }
        })
    }
}

impl Drop for TelemetryExportScope {
    fn drop(&mut self) {
        if self.entered {
            EXPORT_IN_PROGRESS.with(|flag| flag.set(false));
        }
    }
}

/// OTLP/HTTP JSON [`LogSink`] backed by [`OutboundHttpClient`].
#[derive(Clone)]
pub struct OtlpHttpSink {
    client: OutboundHttpClient,
    endpoint_url: String,
    timeout_ms: u64,
    max_response_bytes: u64,
    max_retries: u32,
    base_backoff_ms: u64,
    headers: Vec<(String, Redacted<String>)>,
    failures: Arc<AtomicU64>,
    reentrant_drops: Arc<AtomicU64>,
    in_flight: Arc<AtomicUsize>,
}

impl fmt::Debug for OtlpHttpSink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OtlpHttpSink")
            .field("endpoint_url", &self.endpoint_url)
            .field("timeout_ms", &self.timeout_ms)
            .field("max_retries", &self.max_retries)
            .field("headers_count", &self.headers.len())
            .field("failures", &self.failures())
            .field("reentrant_drops", &self.reentrant_drops())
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
            max_retries: 0,
            base_backoff_ms: 0,
            headers: Vec::new(),
            failures: Arc::new(AtomicU64::new(0)),
            reentrant_drops: Arc::new(AtomicU64::new(0)),
            in_flight: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Creates an OTLP/HTTP JSON sink from a validated [`OtlpHttpConfig`].
    #[must_use]
    pub fn from_config(client: OutboundHttpClient, config: OtlpHttpConfig) -> Self {
        Self {
            client,
            endpoint_url: config.endpoint_url,
            timeout_ms: config.timeout_ms,
            max_response_bytes: config.max_response_bytes,
            max_retries: config.max_retries,
            base_backoff_ms: config.base_backoff_ms,
            headers: config.headers,
            failures: Arc::new(AtomicU64::new(0)),
            reentrant_drops: Arc::new(AtomicU64::new(0)),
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

    /// Configures bounded retries for transient `429`/`502`/`503`/`504` and transport errors.
    #[must_use]
    pub const fn with_retry(mut self, max_retries: u32, base_backoff_ms: u64) -> Self {
        self.max_retries = max_retries;
        self.base_backoff_ms = base_backoff_ms;
        self
    }

    /// Appends an outbound HTTP header stored inside [`Redacted`] so `Debug` never leaks secrets.
    #[must_use]
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), Redacted::new(value.into())));
        self
    }

    /// Returns the number of failed export HTTP attempts or `partialSuccess` rejected records.
    #[must_use]
    pub fn failures(&self) -> u64 {
        self.failures.load(Ordering::Relaxed)
    }

    /// Returns the number of re-entrant export calls dropped by [`TelemetryExportScope`].
    #[must_use]
    pub fn reentrant_drops(&self) -> u64 {
        self.reentrant_drops.load(Ordering::Relaxed)
    }

    fn emit_blocking(&self, line: &str) {
        let Some(_scope) = TelemetryExportScope::try_enter() else {
            self.reentrant_drops.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let mut req_headers = Vec::with_capacity(self.headers.len() + 1);
        req_headers.push((String::from("content-type"), String::from("application/json")));
        for (name, value) in &self.headers {
            if name.eq_ignore_ascii_case("content-type") {
                continue;
            }
            req_headers.push((name.clone(), value.expose().to_owned()));
        }
        let target = ClientTarget::Url(self.endpoint_url.clone());

        for attempt in 0..=self.max_retries {
            match self.client.fetch_response_method(
                &target,
                "POST",
                line.as_bytes(),
                &req_headers,
                self.max_response_bytes,
                self.timeout_ms,
            ) {
                Ok(resp) if resp.is_success() => {
                    let rejected = parse_partial_success_rejected(&resp.body);
                    if rejected > 0 {
                        self.failures.fetch_add(rejected, Ordering::Relaxed);
                    }
                    return;
                }
                Ok(resp)
                    if is_retryable_status(resp.status) && attempt < self.max_retries =>
                {
                    let wait_ms = resp
                        .header("retry-after")
                        .and_then(parse_retry_after_secs)
                        .map_or_else(
                            || self.backoff_ms(attempt),
                            |secs| secs.saturating_mul(1_000),
                        );
                    if wait_ms > 0 {
                        std::thread::sleep(Duration::from_millis(wait_ms));
                    }
                }
                Err(_) if attempt < self.max_retries => {
                    let wait_ms = self.backoff_ms(attempt);
                    if wait_ms > 0 {
                        std::thread::sleep(Duration::from_millis(wait_ms));
                    }
                }
                Ok(_) | Err(_) => {
                    self.failures.fetch_add(1, Ordering::Relaxed);
                    return;
                }
            }
        }
    }

    const fn backoff_ms(&self, attempt: u32) -> u64 {
        let shift = if attempt > 6 { 6 } else { attempt };
        self.base_backoff_ms.saturating_mul(1_u64 << shift)
    }
}

const fn is_retryable_status(status: u16) -> bool {
    matches!(status, 429 | 502 | 503 | 504)
}

struct InFlightSlot(Arc<AtomicUsize>);

impl Drop for InFlightSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl LogSink for OtlpHttpSink {
    fn emit(&self, line: &str) {
        if EXPORT_IN_PROGRESS.with(Cell::get) {
            self.reentrant_drops.fetch_add(1, Ordering::Relaxed);
            return;
        }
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
