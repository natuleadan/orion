//! Levelled error-status chain for terminal post-outcome errors.

#[cfg(feature = "resilience")]
use std::collections::BTreeMap;

use orion_contracts::{DomainError, OperationOutput};
#[cfg(feature = "resilience")]
use orion_security::{HeaderSanitize, escape_json_string};

use super::Pipeline;
#[cfg(feature = "resilience")]
use crate::request_hooks::ErrorRecoveryChain;
use crate::route_policies::RoutePolicy;

impl Pipeline {
    /// Sets the pipeline-global error-status chain (opt-in levels;
    /// only the global and default slots are read from the pipeline).
    #[cfg(feature = "resilience")]
    #[must_use]
    pub fn with_error_chain(mut self, chain: ErrorRecoveryChain) -> Self {
        self.error_chain = chain;
        self
    }

    /// Applies the chain to a terminal error, returning the resolved output or error.
    pub(super) fn finish_chained(
        &self,
        route: Option<(&str, &RoutePolicy)>,
        error: DomainError,
    ) -> Result<OperationOutput, DomainError> {
        #[cfg(feature = "resilience")]
        if let Some(output) = self.chained_error(route, &error) {
            return Ok(output);
        }
        Err(error)
    }

    /// Resolves route → group → global → default for a terminal error.
    ///
    /// Returns `None` when no level is configured or the resolved status
    /// equals the kind status (callers keep the plain error path then).
    #[cfg(feature = "resilience")]
    pub(super) fn chained_error(
        &self,
        route: Option<(&str, &RoutePolicy)>,
        err: &DomainError,
    ) -> Option<OperationOutput> {
        let route_chain = route.map(|(_, policy)| &policy.error_chain);
        let resolved = route_chain
            .and_then(ErrorRecoveryChain::route_status)
            .or_else(|| route_chain.and_then(ErrorRecoveryChain::group_status))
            .or_else(|| self.error_chain.global_status())
            .or_else(|| self.error_chain.default_status())?;
        if resolved == err.kind().http_status() {
            return None;
        }
        let mut metadata = BTreeMap::new();
        metadata.insert(String::from("Content-Type"), String::from("application/problem+json"));
        Some(OperationOutput { status: resolved, payload: problem_body(err, resolved), metadata })
    }
}

/// Renders a terminal error through a parent←child cascade of renderers,
/// clearing any stale normal-payload `Content-Length` or `Content-Type` headers
/// when unreplaced and enforcing `max_resp`.
///
/// # Errors
///
/// Returns [`DomainError`] (`PayloadTooLarge`) if the rendered payload exceeds `max_resp`.
pub(crate) fn render_error_cascade(
    renderers: &[super::ErrorRendererFn],
    ctx: &orion_contracts::CallContext,
    error: &DomainError,
    max_resp: Option<u64>,
) -> Result<Option<OperationOutput>, DomainError> {
    for renderer in renderers.iter().rev() {
        if let Some(mut output) = renderer(ctx, error) {
            output
                .metadata
                .retain(|k, _| !k.eq_ignore_ascii_case("content-length"));
            if max_resp.is_some_and(|cap| u64::try_from(output.payload.len()).unwrap_or(u64::MAX) > cap) {
                return Err(DomainError::new(
                    orion_contracts::ErrorKind::PayloadTooLarge,
                    "RESPONSE_CEILING_EXCEEDED",
                    "response exceeded MaxResponseBytes",
                ));
            }
            return Ok(Some(output));
        }
    }
    Ok(None)
}

/// Renders the shared RFC 9457 shape at an overridden status.
///
/// Redaction keys on the error kind, never on the override: a 5xx kind
/// stays generic even when a level maps it below 500.
#[cfg(feature = "resilience")]
fn problem_body(err: &DomainError, status: u16) -> Vec<u8> {
    let kind_status = err.kind().http_status();
    let (title, detail, code) = if kind_status >= 500 {
        ("Internal Server Error", "internal server error", "internal_error")
    } else {
        ("Domain Error", err.message(), err.code())
    };
    let title = escape_json_string(title);
    let detail = escape_json_string(&HeaderSanitize::sanitize_component_cow(detail));
    let code = escape_json_string(&HeaderSanitize::sanitize_component_cow(code));
    format!(
        "{{\"type\":\"about:blank\",\"title\":\"{title}\",\"status\":{status},\"detail\":\"{detail}\",\"code\":\"{code}\"}}"
    )
    .into_bytes()
}
