//! Isolated per-request dispatch joining with cancellation-safe abort.

use std::sync::Arc;

use super::{BTreeMap, ConnectionTargets, DispatchResult, DomainError, Duration, ErrorKind, HttpRequest, SocketAddr, complete_shed_permit, dispatch_with_hooks_tracked, internal, transport_request_budget_ms};

struct AbortOnDrop(Option<tokio::task::AbortHandle>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

pub(super) async fn dispatch_isolated(
    targets: ConnectionTargets,
    mut request: HttpRequest,
    peer: SocketAddr,
    request_id: &str,
    subject_slot: Option<Arc<std::sync::Mutex<Option<String>>>>,
    query_credential_slot: Option<Arc<std::sync::atomic::AtomicBool>>,
) -> Result<(u16, Vec<u8>, BTreeMap<String, String>), DomainError> {
    let ConnectionTargets { mux, invoker, factory, admission: _, policies, cancellation, hooks, transport_security: _, peer_credentials } = targets;
    let started = std::time::Instant::now();
    let timeout_ms = transport_request_budget_ms(&policies, &request);
    let mut shed_permit = crate::load_shedder::admit_policies(&policies, crate::access_log::unix_ms_u64(), &request.path, &request.headers, peer)?;
    let hooks_ref = hooks.clone();
    let destroy_emitted = hooks.as_ref().map(|_| Arc::new(std::sync::atomic::AtomicBool::new(false)));
    let tracked_destroy = destroy_emitted.clone();
    if matches!(policies.dispatch_profile, crate::server_config::DispatchProfile::Inline) {
        let dispatch = dispatch_with_hooks_tracked(
            mux.as_ref(), invoker.as_ref(), factory.as_ref(), &mut request, peer, &policies, &cancellation,
            hooks, peer_credentials, tracked_destroy, subject_slot, query_credential_slot, request_id,
        );
        let outcome = match timeout_ms {
            Some(budget_ms) => tokio::time::timeout(Duration::from_millis(budget_ms), dispatch).await,
            None => Ok(dispatch.await),
        };
        let result: DispatchResult = outcome.unwrap_or_else(|_| {
            if policies.red_metrics { crate::access_log::record_http_outcome(504, started); }
            crate::request_hooks::emit_panicked_dispatch_once(hooks_ref.as_ref(), request_id, 504, "HTTP_REQUEST_TIMEOUT", destroy_emitted.as_deref());
            Err(DomainError::new(ErrorKind::Timeout, "HTTP_REQUEST_TIMEOUT", "request timed out"))
        });
        complete_shed_permit(shed_permit.take(), &result, started);
        return result;
    }
    let record_outcome = policies.red_metrics;
    let request_id_owned = request_id.to_owned();
    let joined_fut = tokio::spawn(async move {
        dispatch_with_hooks_tracked(
            mux.as_ref(), invoker.as_ref(), factory.as_ref(), &mut request, peer, &policies,
            &cancellation, hooks, peer_credentials, tracked_destroy, subject_slot, query_credential_slot, &request_id_owned,
        )
        .await
    });
    let abort_handle = joined_fut.abort_handle();
    let mut abort_guard = AbortOnDrop(Some(abort_handle.clone()));
    let joined_outcome = match timeout_ms {
        Some(budget_ms) => tokio::time::timeout(Duration::from_millis(budget_ms), joined_fut).await,
        None => Ok(joined_fut.await),
    };
    match joined_outcome {
        Ok(Ok(output)) => {
            abort_guard.0 = None;
            complete_shed_permit(shed_permit.take(), &output, started);
            output
        }
        Ok(Err(join)) if join.is_panic() => {
            abort_guard.0 = None;
            if record_outcome { crate::access_log::record_http_outcome(500, started); }
            crate::request_hooks::emit_panicked_dispatch_once(hooks_ref.as_ref(), request_id, 500, "HTTP_SERVER", destroy_emitted.as_deref());
            Err(DomainError::new(ErrorKind::Internal, "HTTP_SERVER", "request handler panicked"))
        }
        Ok(Err(_)) => {
            abort_guard.0 = None;
            if record_outcome { crate::access_log::record_http_outcome(503, started); }
            crate::request_hooks::emit_panicked_dispatch_once(hooks_ref.as_ref(), request_id, 503, "HTTP_SERVER", destroy_emitted.as_deref());
            Err(internal("request cancelled"))
        }
        Err(_) => {
            abort_handle.abort();
            abort_guard.0 = None;
            if record_outcome { crate::access_log::record_http_outcome(504, started); }
            crate::request_hooks::emit_panicked_dispatch_once(hooks_ref.as_ref(), request_id, 504, "HTTP_REQUEST_TIMEOUT", destroy_emitted.as_deref());
            Err(DomainError::new(ErrorKind::Timeout, "HTTP_REQUEST_TIMEOUT", "request timed out"))
        }
    }
}
