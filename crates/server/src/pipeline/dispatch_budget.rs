//! Per-route dispatch budget: timeout and failure policy for one logical call.

use orion_resilience::FailurePolicy;

use crate::route_policies::RoutePolicy;

/// Feature-neutral timeout classification resolved from a route policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TimeoutOutcomeKind {
    Client408,
    Upstream504,
}

/// Dispatch budget bundled so `run_intercepted_handler` stays concise.
#[derive(Debug, Clone)]
pub(super) struct DispatchBudget {
    pub(super) timeout_ms: Option<u64>,
    pub(super) failure_policy: FailurePolicy,
    pub(super) timeout_kind: TimeoutOutcomeKind,
    pub(super) route_template: Option<String>,
}

pub(super) fn dispatch_budget(
    route: Option<(&str, &RoutePolicy)>,
    default_failure_policy: FailurePolicy,
    default_timeout_ms: Option<u64>,
) -> DispatchBudget {
    #[cfg(feature = "rest")]
    let timeout_kind = match route.map(|(_, policy)| policy.timeout_status) {
        Some(orion_transport_rest::error::TimeoutStatus::RequestTimeout) => {
            TimeoutOutcomeKind::Client408
        }
        _ => TimeoutOutcomeKind::Upstream504,
    };
    #[cfg(not(feature = "rest"))]
    let timeout_kind = TimeoutOutcomeKind::Upstream504;
    DispatchBudget {
        timeout_ms: match route.and_then(|(_, policy)| policy.timeout_ms) {
            Some(0) => None,
            Some(ms) => Some(ms),
            None => default_timeout_ms,
        },
        failure_policy: route.and_then(|(_, policy)| policy.failure_policy).unwrap_or(default_failure_policy),
        timeout_kind,
        route_template: route.map(|(pattern, _policy)| String::from(pattern)),
    }
}

