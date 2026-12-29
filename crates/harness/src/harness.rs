//! Ephemeral isolated `TestHarness`: 4-protocol in-memory dispatch, barriers, mesh, and zero-leak `.shutdown`.
use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use orion_contracts::{
    CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind, ProjectionRole,
    ReadConsistency, TenantScope,
};
use tokio::sync::{Barrier, watch};
use tokio::task::JoinHandle;

#[path = "harness_determinism.rs"]
mod harness_determinism;
#[path = "harness_faults.rs"]
pub(crate) mod harness_faults;
#[path = "harness_contract.rs"]
mod harness_contract;
#[path = "harness_temp.rs"]
mod harness_temp;

pub use harness_contract::ContractExpectation;
pub use harness_determinism::{HarnessClock, HarnessEntropy, ManualTimerPort};
pub use harness_faults::{FaultAction, FaultInjectingPort, FaultSchedule, HarnessFault};
pub use harness_temp::TempDir;

const MAX_MESH_EVENTS: usize = 1_024;
/// Redirect handling mode for [`TestHarness`] in-memory requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[expect(clippy::exhaustive_enums, reason = "binary redirect policy")]
pub enum HarnessRedirectPolicy {
 /// Return `3xx` responses directly without following `Location`.
    #[default]
    NoFollow,
 /// Follow `3xx` redirects internally.
    Follow,
}
/// In-memory response returned by [`TestHarness`] protocol helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarnessResponse {
 /// HTTP or status code.
    pub status: u16,
 /// Lowercase response headers.
    pub headers: BTreeMap<String, String>,
 /// Raw response body bytes.
    pub body: Vec<u8>,
}
impl HarnessResponse {
 /// Asserts that `header_name` is absent.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] (`InvalidInput`) if the header is present.
    pub fn assert_header_absent(&self, header_name: &str) -> Result<(), DomainError> {
        let lower = header_name.to_ascii_lowercase();
        if self.headers.contains_key(&lower) {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "HARNESS_HEADER_PRESENT",
                "forbidden header leaked in response",
            ));
        }
        Ok(())
    }
 /// Asserts that `header_name` does not contain `needle` (e.g. `Set-Cookie` opacity).
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] (`InvalidInput`) if `needle` appears in the header value.
    pub fn assert_header_not_contains(&self, header_name: &str, needle: &str) -> Result<(), DomainError> {
        let lower = header_name.to_ascii_lowercase();
        if let Some(val) = self.headers.get(&lower)
            && val.contains(needle)
        {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "HARNESS_HEADER_LEAK",
                "sensitive substring leaked in response header",
            ));
        }
        Ok(())
    }
}
/// Deterministic event recorder for async state-machine tests.
#[derive(Debug, Default, Clone)]
pub struct EventRecorder {
    events: Vec<String>,
}
impl EventRecorder {
 /// Records an event label.
    pub fn record(&mut self, event: impl Into<String>) {
        self.events.push(event.into());
    }
 /// Polls `step` up to `max_steps` until `predicate(&self.events)` returns `true`.
    pub fn drive_until<FStep, FPred>(
        &mut self,
        max_steps: usize,
        mut step: FStep,
        predicate: FPred,
    ) -> bool
    where
        FStep: FnMut(&mut Self),
        FPred: Fn(&[String]) -> bool,
    {
        for _ in 0..max_steps {
            if predicate(&self.events) {
                return true;
            }
            step(self);
        }
        predicate(&self.events)
    }
 /// Returns recorded events.
    pub fn events(&self) -> &[String] {
        &self.events
    }
}
/// Deterministic test token builder for auth boundary tests (`TokenForger`).
#[derive(Debug, Clone, Copy, Default)]
pub struct TokenForger;
impl TokenForger {
 /// Forges a synthetic bearer token string for isolated harness tests.
    pub fn bearer_for(subject: &str, role: &str) -> String {
        format!("test-token.{subject}.{role}")
    }
}
/// In-memory two-node mesh for cross-service test scenarios (`TestMesh`).
#[derive(Debug, Default)]
pub struct TestMesh {
    links: BTreeMap<(String, String), Vec<Vec<u8>>>,
    events: usize, max_events: usize,
}
impl TestMesh {
    /// Sets the queued-payload cap (`0` = the 1024 default).
    #[must_use] pub fn with_max_events(mut self, max_events: usize) -> Self { self.max_events = max_events; self }

    /// Sends `payload` from `from` to `to`, dropping it when the global cap is reached.
    pub fn send(&mut self, from: &str, to: &str, payload: Vec<u8>) {
        let _ = self.try_send(from, to, payload);
    }
    /// Sends `payload` from `from` to `to`, rejecting overflow instead of growing without bound.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`RateLimited`) after the configured queued-payload cap.
    pub fn try_send(&mut self, from: &str, to: &str, payload: Vec<u8>) -> Result<(), DomainError> {
        let cap = if self.max_events == 0 { MAX_MESH_EVENTS } else { self.max_events };
        if self.events >= cap {
            return Err(DomainError::new(
                ErrorKind::RateLimited,
                "HARNESS_MESH_OVERFLOW",
                "test mesh event cap reached",
            ));
        }
        self.events += 1;
        self.links
            .entry((String::from(from), String::from(to)))
            .or_default()
            .push(payload);
        Ok(())
    }
 /// Receives queued payloads sent from `from` to `to`.
    pub fn recv(&mut self, from: &str, to: &str) -> Vec<Vec<u8>> {
        self.links
            .remove(&(String::from(from), String::from(to)))
            .unwrap_or_default()
    }
}
/// Tabular role-to-operation authorization matrix (`PolicyMatrix`).
#[derive(Debug, Default, Clone)]
pub struct PolicyMatrix {
    rules: BTreeMap<(String, String), u16>,
}
impl PolicyMatrix {
 /// Registers expected HTTP status (`200`/`403`/`404`) for `(role, route)`.
    pub fn expect(&mut self, role: &str, route: &str, status: u16) {
        self.rules
            .insert((String::from(role), String::from(route)), status);
    }
 /// Evaluates `(role, route)` against `actual_status`.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] if no rule matches or `actual_status` differs.
    pub fn verify(&self, role: &str, route: &str, actual_status: u16) -> Result<(), DomainError> {
        let expected = self
            .rules
            .get(&(String::from(role), String::from(route)))
            .copied()
            .ok_or_else(|| {
                DomainError::new(ErrorKind::NotFound, "MATRIX_RULE_MISSING", "missing matrix rule")
            })?;
        if expected != actual_status {
            return Err(DomainError::new(
                ErrorKind::Forbidden,
                "MATRIX_STATUS_MISMATCH",
                "policy matrix status mismatch",
            ));
        }
        Ok(())
    }
}
/// Isolated ephemeral test harness ensuring zero leaked async tasks on `.shutdown`.
#[derive(Debug)]
pub struct TestHarness {
    overrides: BTreeMap<String, String>,
    port_overrides: BTreeMap<String, u16>,
    pub(crate) shutdown_tx: watch::Sender<bool>,
    pub(crate) shut_down: Arc<AtomicBool>,
    pub(crate) tasks: Vec<JoinHandle<()>>,
    redirect_policy: HarnessRedirectPolicy, max_redirects: usize,
    clock: HarnessClock,
    entropy: HarnessEntropy,
    fault: HarnessFault,
}
impl Default for TestHarness {
    fn default() -> Self {
        Self::new()
    }
}
impl TestHarness {
 /// Creates an isolated [`TestHarness`] with no shared global state.
    pub fn new() -> Self {
        let (shutdown_tx, _rx) = watch::channel(false);
        Self {
            overrides: BTreeMap::new(),
            port_overrides: BTreeMap::new(),
            shutdown_tx,
            shut_down: Arc::new(AtomicBool::new(false)),
            tasks: Vec::new(),
            redirect_policy: HarnessRedirectPolicy::NoFollow, max_redirects: crate::harness_redirect::MAX_HARNESS_REDIRECTS,
            clock: HarnessClock::new(0),
            entropy: HarnessEntropy::new(0x9E37_79B9_7F4A_7C15),
            fault: HarnessFault::None,
        }
    }
 /// Registers an isolated configuration/provider override for this test instance.
    #[must_use]
    pub fn with_override(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.overrides.insert(key.into(), value.into());
        self
    }
 /// Registers an isolated port override.
    #[must_use]
    pub fn override_port(mut self, service: impl Into<String>, port: u16) -> Self {
        self.port_overrides.insert(service.into(), port);
        self
    }
 /// Configures [`HarnessRedirectPolicy`].
    #[must_use]
    pub const fn with_redirect_policy(mut self, policy: HarnessRedirectPolicy) -> Self { self.redirect_policy = policy; self }
    /// Sets how many redirects are followed before the hop limit errors (default 3).
    #[must_use] pub const fn with_max_redirects(mut self, max_redirects: usize) -> Self { self.max_redirects = max_redirects; self }
 /// Reads an override value.
    pub fn get_override(&self, key: &str) -> Option<&str> {
        self.overrides.get(key).map(String::as_str)
    }
 /// Reads a port override value.
    pub fn get_port_override(&self, service: &str) -> Option<u16> {
        self.port_overrides.get(service).copied()
    }
 /// Returns a shareable shutdown flag handle to verify post-shutdown rejection.
    pub fn shutdown_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shut_down)
    }
 /// Returns an already-cancelled [`CallContext`] for pre-cancellation adversarial tests.
    pub fn pre_cancelled_context() -> CallContext {
        let token = CancellationToken::new();
        token.cancel();
        CallContext::new(
            TenantScope::Global,
            CorrelationId::default(),
            token,
            ReadConsistency::Primary,
            ProjectionRole::default(),
        )
    }
    pub(crate) fn ensure_active(&self) -> Result<(), DomainError> {
        if self.shut_down.load(Ordering::Acquire) {
            return Err(DomainError::new(
                ErrorKind::Unavailable,
                "HARNESS_SHUT_DOWN",
                "test harness has been shut down",
            ));
        }
        Ok(())
    }
 /// Returns a [`crate::TestClient`] bound to this harness.
    pub const fn client(&self) -> crate::TestClient<'_> {
        crate::TestClient::new(self)
    }
 /// Executes an in-memory REST request through `handler`, rejecting calls after shutdown.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] (`Unavailable`) if the harness was shut down.
    pub fn request_rest<F>(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        handler: F,
    ) -> Result<HarnessResponse, DomainError>
    where
        F: FnOnce(&str, &str, &[u8]) -> HarnessResponse,
    {
        self.ensure_active()?;
        let response = handler(method, path, body);
        if self.redirect_policy == HarnessRedirectPolicy::NoFollow
            && (300..400).contains(&response.status)
        {
            return Ok(response);
        }
        Ok(response)
    }
    /// Executes an in-memory REST request following a bounded chain of `Location` headers.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] on shutdown, unsafe `Location`, redirect loop or hop limit.
    pub fn request_rest_following<F>(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        handler: F,
    ) -> Result<HarnessResponse, DomainError>
    where
        F: FnMut(&str, &str, &[u8]) -> HarnessResponse,
    {
        self.ensure_active()?;
        crate::harness_redirect::follow_redirects(method, path, body, self.max_redirects, handler)
    }
 /// Executes a raw byte request without implicit JSON wrapping.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] if shut down.
    pub fn request_raw<F>(&self, raw: &[u8], handler: F) -> Result<Vec<u8>, DomainError>
    where
        F: FnOnce(&[u8]) -> Vec<u8>,
    {
        self.ensure_active()?;
        Ok(handler(raw))
    }
 /// Executes an in-memory WebSocket frame exchange through `handler` and `WssFrameCodec`, rejecting calls after shutdown.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] (`Unavailable`) if the harness was shut down or [`ErrorKind::InvalidInput`] on invalid frames.
    pub fn request_wss<F>(
        &self,
        path: &str,
        outbound_frames: &[Vec<u8>],
        handler: F,
    ) -> Result<Vec<Vec<u8>>, DomainError>
    where
        F: FnOnce(&str, &[Vec<u8>]) -> Vec<Vec<u8>>,
    {
        self.ensure_active()?;
        crate::test_client::dispatch_wss_codec(path, outbound_frames, handler)
    }
 /// Executes an in-memory Server-Sent Events stream exchange through `handler` and [`orion_client::SseClient`], rejecting calls after shutdown.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] (`Unavailable`) if the harness was shut down or [`ErrorKind::InvalidInput`] on invalid SSE frames.
    pub fn request_sse<F>(
        &self,
        path: &str,
        last_event_id: Option<&str>,
        handler: F,
    ) -> Result<Vec<String>, DomainError>
    where
        F: FnOnce(&str, Option<&str>) -> Vec<String>,
    {
        self.ensure_active()?;
        crate::test_client::dispatch_sse_codec(path, last_event_id, handler)
    }
 /// Executes an in-memory gRPC unary call through `handler` and `orion-transport-grpc` framing, rejecting calls after shutdown.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] (`Unavailable`) if the harness was shut down or [`ErrorKind::InvalidInput`] on framing overflow.
    pub fn request_grpc<F>(
        &self,
        service: &str,
        method: &str,
        payload: &[u8],
        handler: F,
    ) -> Result<HarnessResponse, DomainError>
    where
        F: FnOnce(&str, &str, &[u8]) -> HarnessResponse,
    {
        self.ensure_active()?;
        crate::test_client::dispatch_grpc_codec(service, method, payload, handler)
    }
    /// Runs `n` concurrent async tasks synchronized on a [`Barrier`], keeping join failures visible.
    pub async fn run_with_barrier_checked<F, Fut>(
        n: usize,
        task_fn: F,
    ) -> Vec<Result<Fut::Output, DomainError>>
    where
        F: Fn(usize) -> Fut,
        Fut: Future + Send + 'static,
        Fut::Output: Send + 'static,
    {
        let barrier = Arc::new(Barrier::new(n.max(1)));
        let mut handles = Vec::with_capacity(n);
        for idx in 0..n {
            let b = Arc::clone(&barrier);
            let fut = task_fn(idx);
            handles.push(tokio::spawn(async move {
                b.wait().await;
                fut.await
            }));
        }
        let mut results = Vec::with_capacity(n);
        for handle in handles {
            results.push(handle.await.map_err(|_err| {
                DomainError::new(
                    ErrorKind::Unavailable,
                    "HARNESS_BARRIER_TASK_FAILED",
                    "harness barrier task failed",
                )
            }));
        }
        results
    }
    /// Runs `n` concurrent async tasks synchronized on a [`Barrier`].
    pub async fn run_with_barrier<F, Fut>(n: usize, task_fn: F) -> Vec<Fut::Output>
    where
        F: Fn(usize) -> Fut,
        Fut: Future + Send + 'static,
        Fut::Output: Send + 'static,
    {
        Self::run_with_barrier_checked(n, task_fn)
            .await
            .into_iter()
            .filter_map(Result::ok)
            .collect()
    }
 /// Subscribes to the harness shutdown signal.
    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }
 /// Spawns a tracked background task owned by this harness.
    pub fn spawn_tracked<F>(&mut self, fut: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.tasks.push(tokio::spawn(fut));
    }
 /// Signals shutdown and awaits every tracked task with a bounded timeout.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] if a tracked task panics or exceeds `timeout_ms`.
    pub async fn drain(mut self, timeout_ms: u64) -> Result<usize, DomainError> {
        self.shut_down.store(true, Ordering::Release);
        let _ = self.shutdown_tx.send(true);
        let mut joined = 0_usize;
        let mut leaked = false;
        for mut handle in self.tasks.drain(..) {
            match tokio::time::timeout(Duration::from_millis(timeout_ms), &mut handle).await {
                Ok(Ok(())) => joined += 1,
                Ok(Err(_)) => {
                    leaked = true;
                }
                Err(_) => {
                    handle.abort();
                    let _ = handle.await;
                    leaked = true;
                }
            }
        }
        if leaked {
            return Err(DomainError::new(
                ErrorKind::Unavailable,
                "FACADE_HARNESS_TASK_LEAK",
                "tracked harness task failed to exit cleanly",
            ));
        }
        Ok(joined)
    }
 /// Signals shutdown with the default two-second leak deadline.
 ///
 /// # Panics
 ///
 /// Panics if a tracked task panics or leaks past the deadline.
    pub async fn shutdown(self) {
        self.drain(2_000)
            .await
            .expect("TestHarness detected leaked or panicked async tasks");
    }
}
