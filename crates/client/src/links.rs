//! Composable [`OutboundLink`] chain: conditional split, `Last-Event-ID` retry, and bounded in-flight dedupe.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use orion_contracts::ports::BoxFuture;
use orion_contracts::{CancellationToken, DomainError};
use tokio::sync::Notify;

use crate::client::OutboundResponse;
use crate::request_descriptor::OutboundVerb;

/// Classification of an outbound call for link policies (dedupe / retry safety).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OutboundCallKind {
    /// Idempotent read query eligible for deduplication and retry.
    Query,
    /// State-changing mutation (never deduplicated; never retried by default).
    Mutation,
    /// Long-lived streaming call (never deduplicated; retry preserves `last_event_id`).
    Stream,
}

/// Outbound request envelope flowing through a [`LinkChain`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct OutboundCall {
    /// HTTP verb.
    pub verb: OutboundVerb,
    /// Target URL.
    pub target: String,
    /// Request headers.
    pub headers: BTreeMap<String, String>,
    /// Optional request body bytes.
    pub body: Vec<u8>,
    /// Semantic kind governing dedupe and retry eligibility.
    pub kind: OutboundCallKind,
    /// Optional `Last-Event-ID` preserved across stream retries.
    pub last_event_id: Option<String>,
    /// Caller cancellation token.
    pub cancellation: CancellationToken,
}

/// Terminal transport function at the end of a [`LinkChain`].
pub type TransportLinkFn = Arc<
    dyn Fn(OutboundCall) -> BoxFuture<'static, Result<OutboundResponse, DomainError>> + Send + Sync,
>;

/// Continuation handle passed to [`OutboundLink::invoke`].
pub struct NextLink<'a> {
    links: &'a [Arc<dyn OutboundLink>],
    terminal: &'a TransportLinkFn,
}

impl std::fmt::Debug for NextLink<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NextLink")
            .field("remaining_links", &self.links.len())
            .finish_non_exhaustive()
    }
}

impl<'a> NextLink<'a> {
    /// Invokes the next link in the chain, or the terminal transport when exhausted.
    pub fn invoke(
        self,
        call: OutboundCall,
    ) -> BoxFuture<'a, Result<OutboundResponse, DomainError>> {
        if let Some((first, rest)) = self.links.split_first() {
            first.invoke(
                call,
                NextLink {
                    links: rest,
                    terminal: self.terminal,
                },
            )
        } else {
            (self.terminal)(call)
        }
    }
}

/// Composable outbound link intercepting, splitting, retrying, or deduplicating [`OutboundCall`]s.
pub trait OutboundLink: Send + Sync {
    /// Executes this link around `next`.
    fn invoke<'a>(
        &'a self,
        call: OutboundCall,
        next: NextLink<'a>,
    ) -> BoxFuture<'a, Result<OutboundResponse, DomainError>>;
}

/// Composed chain of [`OutboundLink`] middleware terminating at a [`TransportLinkFn`].
#[derive(Clone)]
pub struct LinkChain {
    links: Vec<Arc<dyn OutboundLink>>,
    terminal: TransportLinkFn,
}

impl std::fmt::Debug for LinkChain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkChain")
            .field("link_count", &self.links.len())
            .finish_non_exhaustive()
    }
}

impl LinkChain {
    /// Creates a chain from `links` and `terminal`.
    #[must_use]
    pub fn new(links: Vec<Arc<dyn OutboundLink>>, terminal: TransportLinkFn) -> Self {
        Self { links, terminal }
    }

    /// Executes `call` through the link chain.
    ///
    /// # Errors
    ///
    /// Propagates any [`DomainError`] returned by a link or the terminal transport.
    pub async fn execute(&self, call: OutboundCall) -> Result<OutboundResponse, DomainError> {
        NextLink {
            links: &self.links,
            terminal: &self.terminal,
        }
        .invoke(call)
        .await
    }
}

/// Routes each [`OutboundCall`] to `true_branch` or `false_branch` based on a predicate.
pub struct SplitLink<P>
where
    P: Fn(&OutboundCall) -> bool + Send + Sync,
{
    predicate: P,
    true_branch: Arc<dyn OutboundLink>,
    false_branch: Arc<dyn OutboundLink>,
}

impl<P: Fn(&OutboundCall) -> bool + Send + Sync> std::fmt::Debug for SplitLink<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SplitLink").finish_non_exhaustive()
    }
}

impl<P: Fn(&OutboundCall) -> bool + Send + Sync> SplitLink<P> {
    /// Creates a conditional routing link.
    #[must_use]
    pub fn new(
        predicate: P,
        true_branch: Arc<dyn OutboundLink>,
        false_branch: Arc<dyn OutboundLink>,
    ) -> Self {
        Self {
            predicate,
            true_branch,
            false_branch,
        }
    }
}

impl<P: Fn(&OutboundCall) -> bool + Send + Sync> OutboundLink for SplitLink<P> {
    fn invoke<'a>(
        &'a self,
        call: OutboundCall,
        next: NextLink<'a>,
    ) -> BoxFuture<'a, Result<OutboundResponse, DomainError>> {
        if (self.predicate)(&call) {
            self.true_branch.invoke(call, next)
        } else {
            self.false_branch.invoke(call, next)
        }
    }
}

/// Configuration for [`RetryLink`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RetryLinkConfig {
    /// Total maximum attempts (including the initial try; clamped to `>= 1`).
    pub max_attempts: u32,
    /// Initial backoff delay in milliseconds.
    pub base_delay_ms: u64,
    /// Maximum capped backoff delay in milliseconds.
    pub max_delay_ms: u64,
    /// Opt-in flag allowing retries of [`OutboundCallKind::Mutation`] (default `false`).
    pub retry_mutations: bool,
}

impl Default for RetryLinkConfig {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            base_delay_ms: 25,
            max_delay_ms: 500,
            retry_mutations: false,
        }
    }
}

/// Retries transient [`DomainError::is_retryable_stream_error`] failures while preserving `Last-Event-ID`.
#[derive(Debug, Clone, Copy)]
pub struct RetryLink {
    config: RetryLinkConfig,
}

impl RetryLink {
    /// Creates a retry link with `config`.
    #[must_use]
    pub const fn new(config: RetryLinkConfig) -> Self {
        Self { config }
    }
}

impl OutboundLink for RetryLink {
    fn invoke<'a>(
        &'a self,
        call: OutboundCall,
        next: NextLink<'a>,
    ) -> BoxFuture<'a, Result<OutboundResponse, DomainError>> {
        let max_attempts = self.config.max_attempts.max(1);
        let base_delay = self.config.base_delay_ms;
        let max_delay = self.config.max_delay_ms.max(base_delay);
        let retry_mutations = self.config.retry_mutations;
        Box::pin(async move {
            let mut attempt = 0_u32;
            loop {
                attempt = attempt.saturating_add(1);
                let mut current = call.clone();
                if let Some(ref id) = current.last_event_id
                    && !id.is_empty()
                    && !id.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
                {
                    current
                        .headers
                        .retain(|k, _| !k.eq_ignore_ascii_case("last-event-id"));
                    current
                        .headers
                        .insert(String::from("last-event-id"), id.clone());
                }
                let next_step = NextLink {
                    links: next.links,
                    terminal: next.terminal,
                };
                match next_step.invoke(current).await {
                    Ok(resp) => return Ok(resp),
                    Err(err) => {
                        let may_retry_kind = !matches!(call.kind, OutboundCallKind::Mutation)
                            || retry_mutations;
                        if attempt >= max_attempts
                            || !may_retry_kind
                            || !err.is_retryable_stream_error()
                            || call.cancellation.is_cancelled()
                        {
                            return Err(err);
                        }
                        let shift = attempt.saturating_sub(1).min(16);
                        let delay_ms = base_delay
                            .saturating_mul(1_u64 << shift)
                            .min(max_delay);
                        tokio::select! {
                            () = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
                            () = call.cancellation.wait() => return Err(err),
                        }
                    }
                }
            }
        })
    }
}

struct InFlightSlot {
    notify: Notify,
    result: Mutex<Option<Result<OutboundResponse, DomainError>>>,
}

/// Bounded in-flight deduplication link for [`OutboundCallKind::Query`] requests.
///
/// Keys include principal/auth headers (`authorization`, `cookie`, `x-api-key`, `x-tenant-id`)
/// so distinct tenants or credentials never share an in-flight response.
pub struct DedupeLink {
    max_in_flight_keys: usize,
    in_flight: Arc<Mutex<HashMap<[u8; 32], Arc<InFlightSlot>>>>,
}

impl std::fmt::Debug for DedupeLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DedupeLink")
            .field("max_in_flight_keys", &self.max_in_flight_keys)
            .finish_non_exhaustive()
    }
}

impl DedupeLink {
    /// Creates a bounded in-flight deduplication link.
    #[must_use]
    pub fn new(max_in_flight_keys: usize) -> Self {
        Self {
            max_in_flight_keys: max_in_flight_keys.max(1),
            in_flight: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

struct KeyCleanupGuard {
    key: [u8; 32],
    slot: Arc<InFlightSlot>,
    map: Arc<Mutex<HashMap<[u8; 32], Arc<InFlightSlot>>>>,
}

impl Drop for KeyCleanupGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.map.lock() {
            guard.remove(&self.key);
        }
        self.slot.notify.notify_waiters();
    }
}

fn dedupe_key(call: &OutboundCall) -> [u8; 32] {
    let mut buf = Vec::with_capacity(call.target.len() + call.body.len() + 64);
    buf.extend_from_slice(call.verb.as_str().as_bytes());
    buf.push(0);
    buf.extend_from_slice(call.target.as_bytes());
    buf.push(0);
    buf.extend_from_slice(&call.body);
    buf.push(0);
    let mut auth_headers: Vec<(String, &str)> = call
        .headers
        .iter()
        .filter_map(|(k, v)| {
            let lower = k.to_ascii_lowercase();
            matches!(
                lower.as_str(),
                "authorization"
                    | "proxy-authorization"
                    | "cookie"
                    | "x-api-key"
                    | "x-tenant-id"
                    | "x-internal-token"
            )
            .then_some((lower, v.as_str()))
        })
        .collect();
    auth_headers.sort();
    for (lower, v) in auth_headers {
        buf.extend_from_slice(lower.as_bytes());
        buf.push(b':');
        buf.extend_from_slice(v.as_bytes());
        buf.push(0);
    }
    orion_crypto::sha256(&buf)
}

impl OutboundLink for DedupeLink {
    fn invoke<'a>(
        &'a self,
        call: OutboundCall,
        next: NextLink<'a>,
    ) -> BoxFuture<'a, Result<OutboundResponse, DomainError>> {
        if !matches!(call.kind, OutboundCallKind::Query) {
            return next.invoke(call);
        }
        let key = dedupe_key(&call);
        let map = Arc::clone(&self.in_flight);
        let max_keys = self.max_in_flight_keys;
        Box::pin(async move {
            let role = {
                if let Ok(mut guard) = map.lock() {
                    if let Some(existing) = guard.get(&key) {
                        Ok(Arc::clone(existing))
                    } else if guard.len() >= max_keys {
                        Err(None)
                    } else {
                        let slot = Arc::new(InFlightSlot {
                            notify: Notify::new(),
                            result: Mutex::new(None),
                        });
                        guard.insert(key, Arc::clone(&slot));
                        Err(Some(slot))
                    }
                } else {
                    Err(None)
                }
            };
            match role {
                Ok(slot) => {
                    let notified = slot.notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if let Ok(res_guard) = slot.result.lock()
                        && let Some(res) = res_guard.as_ref()
                    {
                        return res.clone();
                    }
                    tokio::select! {
                        () = notified => {}
                        () = call.cancellation.wait() => {
                            return Err(DomainError::new(
                                orion_contracts::ErrorKind::Cancelled,
                                "DEDUPE_FOLLOWER_CANCELLED",
                                "deduped caller cancelled while awaiting leader",
                            ));
                        }
                    }
                    if let Ok(res_guard) = slot.result.lock()
                        && let Some(res) = res_guard.as_ref()
                    {
                        return res.clone();
                    }
                    next.invoke(call).await
                }
                Err(None) => next.invoke(call).await,
                Err(Some(slot)) => {
                    let _cleanup = KeyCleanupGuard {
                        key,
                        slot: Arc::clone(&slot),
                        map: Arc::clone(&map),
                    };
                    let leader_cancel = call.cancellation.clone();
                    let outcome = next.invoke(call).await;
                    let leader_only_cancel = leader_cancel.is_cancelled()
                        && matches!(
                            &outcome,
                            Err(e) if e.kind() == orion_contracts::ErrorKind::Cancelled
                        );
                    if !leader_only_cancel
                        && let Ok(mut res_guard) = slot.result.lock()
                    {
                        *res_guard = Some(outcome.clone());
                    }
                    outcome
                }
            }
        })
    }
}

#[cfg(test)]
#[path = "links_tests.rs"]
mod tests;
