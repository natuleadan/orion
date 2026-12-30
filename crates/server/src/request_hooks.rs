//! Request lifecycle hooks emitted around the real HTTP dispatch path.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use orion_contracts::{CancellationToken, DomainError, ErrorKind, OperationInvoker, PeerCredentials};
use orion_runtime::{GuardRef, HookEvent, HookRegistry, LifecycleEvent};

use crate::http_dispatch::dispatch_with_peer;
use crate::http_server::HttpRequest;
use orion_mux::http_util::fnv_digest;
use orion_mux::mux::ProtocolMux;
use crate::pipeline::Pipeline;
use crate::route_policies::RoutePolicies;

/// Strict request-id acceptance: trimmed, 1..=128 bytes, visible ASCII
/// without space (`0x21..=0x7E`). Returns the trimmed value when valid.
pub(crate) fn strict_valid_request_id(value: &str) -> Option<&str> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || !trimmed.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return None;
    }
    Some(trimmed)
}

static REQUEST_ID_SEQ: AtomicU64 = AtomicU64::new(1);

/// Mints an unpredictable request id from a counter, stdlib hasher output,
/// and system-time nanos hashed with SHA-256 (no new dependency).
pub(crate) fn mint_request_id() -> String {
    use std::fmt::Write as _;
    use std::hash::{BuildHasher, Hasher};
    let mut seed = Vec::with_capacity(40);
    seed.extend_from_slice(&REQUEST_ID_SEQ.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    seed.extend_from_slice(&std::collections::hash_map::RandomState::new().build_hasher().finish().to_le_bytes());
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    seed.extend_from_slice(&nanos.to_le_bytes());
    let digest = orion_crypto::sha256(&seed);
    let mut out = String::with_capacity(32);
    for byte in &digest[..16] {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Derives the effective request id for `mode` without mutating the request.
pub(crate) fn request_id_from_mode(request: &HttpRequest, mode: crate::route_policies::RequestIdMode) -> String {
    match mode {
        crate::route_policies::RequestIdMode::HonorClient => request_id_from(request),
        crate::route_policies::RequestIdMode::Strict => request
            .headers
            .get("x-request-id")
            .and_then(|value| strict_valid_request_id(value))
            .map_or_else(mint_request_id, String::from),
    }
}

pub use crate::request_id::{RequestIdGenerator, normalize_request_id_with_policy};

/// Normalizes the request id once at ingress: in Strict mode the effective
/// id (accepted verbatim or minted) is written back to the
/// `x-request-id` header so every later site reads the same value.
/// Honor mode leaves the request untouched.
pub(crate) fn normalize_request_id(request: &mut HttpRequest, mode: crate::route_policies::RequestIdMode) -> String {
    match mode {
        crate::route_policies::RequestIdMode::HonorClient => request_id_from(request),
        crate::route_policies::RequestIdMode::Strict => {
            let effective = request
                .headers
                .get("x-request-id")
                .and_then(|value| strict_valid_request_id(value))
                .map_or_else(mint_request_id, String::from);
            request
                .headers
                .insert(String::from("x-request-id"), effective.clone());
            effective
        }
    }
}

/// Derives a sanitized request identifier from `x-request-id` or the request digest.
pub(crate) fn request_id_from(request: &HttpRequest) -> String {
    if let Some(id) = request
        .headers
        .get("x-request-id")
        .and_then(|value| value.split_whitespace().next())
        .map(orion_security::HeaderSanitize::sanitize_component)
        .filter(|value| !value.is_empty())
    {
        return id;
    }
    let digest = fnv_digest(&request.method, &request.path, &request.body);
    format!("req-{digest:016x}")
}

/// Emits [`LifecycleEvent::RequestAborted`] when a peer disconnects mid-request.
pub(crate) fn emit_request_aborted(
    hooks: Option<&std::sync::Arc<HookRegistry>>,
    request_id: Option<&str>,
) {
    let Some(registry) = hooks else {
        return;
    };
    let mut ev = HookEvent::new(LifecycleEvent::RequestAborted).with_status_code(499);
    if let Some(id) = request_id.filter(|id| !id.is_empty()) {
        ev = ev.with_request_id(id);
    }
    registry.emit_event(&ev);
}

/// Emits request lifecycle hooks around a pre-dispatch rejection.
pub(crate) fn emit_pre_dispatch_rejection(
    hooks: Option<&std::sync::Arc<HookRegistry>>,
    request_id: Option<&str>,
    status: u16,
    error: &DomainError,
) {
    let Some(registry) = hooks else {
        return;
    };
    let mut init = HookEvent::new(LifecycleEvent::RequestOpened);
    let mut err_ev = HookEvent::new(LifecycleEvent::RequestFaulted)
        .with_status_code(status)
        .with_error_code(error.code());
    let mut destroy = HookEvent::new(LifecycleEvent::RequestClosed).with_status_code(status);
    if let Some(id) = request_id.filter(|id| !id.is_empty()) {
        init = init.with_request_id(id);
        err_ev = err_ev.with_request_id(id);
        destroy = destroy.with_request_id(id);
    }
    registry.emit_event(&init);
    registry.emit_event(&err_ev);
    registry.emit_event(&destroy);
}

/// Completes lifecycle hook emissions when an isolated dispatch task panics or cancels.
pub(crate) fn emit_panicked_dispatch_once(
    hooks: Option<&Arc<HookRegistry>>,
    request_id: &str,
    status: u16,
    code: &str,
    destroy_emitted: Option<&AtomicBool>,
) {
    let Some(registry) = hooks else {
        return;
    };
    registry.emit_event(
        &HookEvent::new(LifecycleEvent::RequestFaulted)
            .with_request_id(request_id)
            .with_status_code(status)
            .with_error_code(code),
    );
    // Without a shared flag the destroy event is left to the dispatch
    // guard's drop (which always runs on unwind), so it emits exactly once.
    if destroy_emitted.is_some_and(|flag| !flag.swap(true, Ordering::AcqRel)) {
        registry.emit_event(
            &HookEvent::new(LifecycleEvent::RequestClosed)
                .with_request_id(request_id)
                .with_status_code(status),
        );
    }
}

struct RequestClosedGuard {
    hooks: Option<Arc<HookRegistry>>,
    request_id: String,
    emitted: Arc<AtomicBool>,
}

impl RequestClosedGuard {
    const fn new(hooks: Option<Arc<HookRegistry>>, request_id: String, emitted: Arc<AtomicBool>) -> Self {
        Self {
            hooks,
            request_id,
            emitted,
        }
    }

    fn complete(&mut self, status: u16) {
        if !self.emitted.swap(true, Ordering::AcqRel)
            && let Some(registry) = &self.hooks
        {
            registry.emit_event(
                &HookEvent::new(LifecycleEvent::RequestClosed)
                    .with_request_id(&self.request_id)
                    .with_status_code(status),
            );
        }
    }
}

impl Drop for RequestClosedGuard {
    fn drop(&mut self) {
        if !self.emitted.swap(true, Ordering::AcqRel)
            && let Some(registry) = &self.hooks
        {
            registry.emit_event(
                &HookEvent::new(LifecycleEvent::RequestClosed).with_request_id(&self.request_id),
            );
        }
    }
}

/// Emits request lifecycle hooks around the real dispatch path.
///
/// # Errors
///
/// Returns [`DomainError`] when dispatch rejects the request.
#[expect(clippy::too_many_arguments, reason = "mirrors the internal dispatch signature")]
pub async fn dispatch_with_hooks(
    mux: &ProtocolMux,
    invoker: &dyn OperationInvoker,
    factory: &(dyn Fn() -> Pipeline + Send + Sync),
    request: &HttpRequest,
    peer: SocketAddr,
    policies: &RoutePolicies,
    cancellation: &CancellationToken,
    hooks: Option<Arc<HookRegistry>>,
) -> Result<(u16, Vec<u8>, BTreeMap<String, String>), DomainError> {
    let destroy_emitted = hooks.as_ref().map(|_| Arc::new(AtomicBool::new(false)));
    let request_id = request_id_from_mode(request, policies.request_id_mode);
    let mut owned = request.clone();
    dispatch_with_hooks_tracked(mux, invoker, factory, &mut owned, peer, policies, cancellation, hooks, None, destroy_emitted, None, None, &request_id).await
}

#[expect(clippy::too_many_arguments, reason = "carries optional UDS peer credentials, subject slot, and destroy gate")]
pub(crate) async fn dispatch_with_hooks_tracked(
    mux: &ProtocolMux,
    invoker: &dyn OperationInvoker,
    factory: &(dyn Fn() -> Pipeline + Send + Sync),
    request: &mut HttpRequest,
    peer: SocketAddr,
    policies: &RoutePolicies,
    cancellation: &CancellationToken,
    hooks: Option<Arc<HookRegistry>>,
    peer_credentials: Option<PeerCredentials>,
    destroy_emitted: Option<Arc<AtomicBool>>,
    subject_slot: Option<Arc<std::sync::Mutex<Option<String>>>>,
    query_credential_slot: Option<Arc<std::sync::atomic::AtomicBool>>,
    request_id: &str,
) -> Result<(u16, Vec<u8>, BTreeMap<String, String>), DomainError> {
    if let Some(registry) = &hooks {
        registry.emit_event(&HookEvent::new(LifecycleEvent::RequestOpened).with_request_id(request_id));
    }
    let mut destroy_guard = hooks.as_ref().map(|registry| {
        RequestClosedGuard::new(
            Some(Arc::clone(registry)),
            request_id.to_owned(),
            destroy_emitted.clone().unwrap_or_else(|| Arc::new(AtomicBool::new(false))),
        )
    });
    let denied_flag = hooks.as_ref().map(|_| Arc::new(AtomicBool::new(false)));
    let injected_factory = || {
        let mut pipeline = factory()
            .with_lifecycle_hooks_opt(hooks.clone())
            .with_subject_slot(subject_slot.clone())
            .with_query_credential_slot(query_credential_slot.clone());
        if let Some(flag) = &denied_flag {
            pipeline = pipeline.with_access_refused_flag(Arc::clone(flag));
        }
        pipeline
    };
    let result =
        dispatch_with_peer(mux, invoker, &injected_factory, request, peer, policies, cancellation, peer_credentials).await;
    let terminal_status = match &result {
        Ok((status, _, _)) => *status,
        Err(error) => error.kind().http_status(),
    };
    if let Some(registry) = &hooks {
        match &result {
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::Forbidden => {
                // Guard denials already emitted by the pipeline with
                // the denying guard's name (per-request flag, immune
                // to concurrent emissions on a shared registry); a
                // Forbidden that reached dispatch without one is
                // reported as `<dispatch>`.
                if !denied_flag.as_ref().is_some_and(|flag| flag.load(Ordering::Relaxed)) {
                    registry.emit_event(
                        &HookEvent::new(LifecycleEvent::AccessRefused {
                            guard: GuardRef::Dispatch,
                        })
                        .with_request_id(request_id)
                        .with_status_code(terminal_status)
                        .with_error_code(error.code()),
                    );
                }
            }
            Err(error) => {
                registry.emit_event(
                    &HookEvent::new(LifecycleEvent::RequestFaulted)
                        .with_request_id(request_id)
                        .with_status_code(terminal_status)
                        .with_error_code(error.code()),
                );
            }
        }
    }
    if let Some(guard) = &mut destroy_guard {
        guard.complete(terminal_status);
    }
    result
}

/// Guard decision: `Allow` continues, `Deny` cuts with `403` before
/// interceptors, `Fail` notifies `RequestFaulted`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GuardOutcome {
    /// Request may continue.
    Allow,
    /// Guard denied with a stable code.
    Deny {
        /// Stable denial code.
        code: &'static str,
    },
    /// Guard or downstream step failed.
    Fail(ErrorKind),
}

impl GuardOutcome {
    /// Maps a guard/pipeline `Result` to a decision (`Forbidden` → `Deny`).
    #[must_use]
    pub fn from_result<T>(result: Result<T, DomainError>) -> Self {
        match result {
            Ok(_) => Self::Allow,
            Err(error) if error.kind() == ErrorKind::Forbidden => Self::Deny {
                code: error.code(),
            },
            Err(error) => Self::Fail(error.kind()),
        }
    }
}

/// First recoverer with output wins (`route → group → global → default`).
#[derive(Debug, Clone, Copy, Default)]
pub struct ErrorRecoveryChain {
    route: Option<u16>,
    group: Option<u16>,
    global: Option<u16>,
    default: Option<u16>,
}

impl ErrorRecoveryChain {
    /// Creates an empty chain (no overrides).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the route-level override.
    #[must_use]
    pub fn with_route(mut self, status: u16) -> Self {
        self.route = Some(status);
        self
    }

    /// Sets the group-level override.
    #[must_use]
    pub fn with_group(mut self, status: u16) -> Self {
        self.group = Some(status);
        self
    }

    /// Sets the global override.
    #[must_use]
    pub fn with_global(mut self, status: u16) -> Self {
        self.global = Some(status);
        self
    }

    /// Sets the default override.
    #[must_use]
    pub fn with_default(mut self, status: u16) -> Self {
        self.default = Some(status);
        self
    }

    /// Returns the route-level override, if set.
    #[must_use]
    pub const fn route_status(&self) -> Option<u16> { self.route }

    /// Returns the group-level override, if set.
    #[must_use]
    pub const fn group_status(&self) -> Option<u16> { self.group }

    /// Returns the global-level override, if set.
    #[must_use]
    pub const fn global_status(&self) -> Option<u16> { self.global }

    /// Returns the default-level override, if set.
    #[must_use]
    pub const fn default_status(&self) -> Option<u16> { self.default }

    /// Resolves the first winner (`route → group → global → default`).
    #[must_use]
    pub fn resolve(&self, fallback: u16) -> u16 {
        self.route
            .or(self.group)
            .or(self.global)
            .or(self.default)
            .unwrap_or(fallback)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_outcome_splits_deny_from_fail() {
        assert_eq!(GuardOutcome::from_result::<()>(Ok(())), GuardOutcome::Allow);
        let deny = GuardOutcome::from_result::<()>(Err(DomainError::new(
            ErrorKind::Forbidden,
            "GUARD_DENY",
            "denied",
        )));
        assert!(matches!(deny, GuardOutcome::Deny { .. }));
        let fail = GuardOutcome::from_result::<()>(Err(DomainError::new(
            ErrorKind::Internal,
            "BOOM",
            "failed",
        )));
        assert!(matches!(fail, GuardOutcome::Fail(_)));
    }

    #[test]
    fn error_chain_prefers_route_over_group_global_default() {
        let chain = ErrorRecoveryChain::new()
            .with_route(400)
            .with_group(401)
            .with_global(402)
            .with_default(500);
        assert_eq!(chain.resolve(503), 400);
        let chain = ErrorRecoveryChain::new().with_group(401).with_default(500);
        assert_eq!(chain.resolve(503), 401);
        let chain = ErrorRecoveryChain::new().with_default(500);
        assert_eq!(chain.resolve(503), 500);
        let chain = ErrorRecoveryChain::new();
        assert_eq!(chain.resolve(503), 503);
    }
}
