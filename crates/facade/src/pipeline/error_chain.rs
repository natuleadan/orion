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

    /// Applies the chain to a terminal error, recording RED exactly once
    /// with the effective status on either path.
    pub(super) fn finish_chained(
        &mut self,
        route: Option<(&str, &RoutePolicy)>,
        error: DomainError,
        now_ms: u64,
    ) -> Result<OperationOutput, DomainError> {
        #[cfg(feature = "resilience")]
        if let Some(output) = self.chained_error(route, &error) {
            self.record_red_outcome(output.status, now_ms);
            return Ok(output);
        }
        self.record_red_outcome(error.kind().http_status(), now_ms);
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
    let detail = escape_json_string(&HeaderSanitize::sanitize_component(detail));
    let code = escape_json_string(&HeaderSanitize::sanitize_component(code));
    format!(
        "{{\"type\":\"about:blank\",\"title\":\"{title}\",\"status\":{status},\"detail\":\"{detail}\",\"code\":\"{code}\"}}"
    )
    .into_bytes()
}
