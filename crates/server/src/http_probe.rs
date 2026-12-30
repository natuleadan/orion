//! Readiness derivation for public and administrative HTTP probes.

use orion_contracts::CancellationToken;
use orion_security::HeaderSanitize;

use orion_mux::mux::ProbeState;

#[path = "probe_dispatch.rs"]
mod probe_dispatch_impl;

pub(crate) use probe_dispatch_impl::is_probe_path;
#[cfg(feature = "resilience")]
pub(crate) use probe_dispatch_impl::{cors_shaped_request, dispatch_probe_paths};
#[cfg(feature = "resilience")]
pub(crate) use probe_dispatch_impl::{fast_get_probe_response, try_handle_fast_exchange};

/// Reports draining while the application cancellation token is signalled.
pub(crate) fn probe_state(cancellation: &CancellationToken) -> ProbeState {
    if cancellation.is_cancelled() {
        ProbeState::Draining
    } else {
        ProbeState::Ready
    }
}

/// Maps a `readiness_report` status onto a mux [`ProbeState`]; unknown codes fail closed.
///
/// `200` maps to [`ProbeState::Ready`], `207` to [`ProbeState::Degraded`],
/// and any other status to [`ProbeState::Draining`].
#[must_use]
pub const fn probe_state_from_status(status: u16) -> ProbeState {
    match status {
        200 => ProbeState::Ready,
        207 => ProbeState::Degraded,
        _ => ProbeState::Draining,
    }
}

/// Rejects a `Host` that cannot safely produce an HTTPS redirect target.
pub(crate) fn host_is_valid(host: &str) -> bool {
    !host.is_empty()
        && !host.contains('/')
        && !host.contains('\\')
        && HeaderSanitize::sanitize_component(host) == host
}

/// Default per-probe evaluation timeout in milliseconds.
pub const DEFAULT_HEALTH_PROBE_TIMEOUT_MS: u64 = 2_000;

/// Polls every future concurrently using the caller task's real waker until
/// all finish or `timeout` elapses, preserving already-completed outcomes.
async fn join_with_timeout<'a, T: Unpin>(
    futures: impl Iterator<Item = orion_contracts::BoxFuture<'a, T>>,
    timeout: std::time::Duration,
) -> Vec<Result<T, ()>> {
    use core::future::Future;
    use core::pin::Pin;
    use core::task::{Context, Poll};

    struct JoinUntil<'a, T> {
        pending: Vec<Pin<Box<dyn Future<Output = T> + Send + 'a>>>,
        out: Vec<Option<T>>,
        done: usize,
        deadline: Pin<Box<tokio::time::Sleep>>,
    }

    impl<T: Unpin> Future for JoinUntil<'_, T> {
        type Output = Vec<Option<T>>;
        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let this = self.get_mut();
            for (slot, fut) in this.pending.iter_mut().enumerate() {
                if this.out[slot].is_none() && let Poll::Ready(value) = fut.as_mut().poll(cx) {
                    this.out[slot] = Some(value);
                    this.done += 1;
                }
            }
            if this.done == this.pending.len() || this.deadline.as_mut().poll(cx).is_ready() {
                return Poll::Ready(core::mem::take(&mut this.out));
            }
            Poll::Pending
        }
    }

    let pending: Vec<Pin<Box<dyn Future<Output = T> + Send + 'a>>> = futures.collect();
    if pending.is_empty() { return Vec::new(); }
    let mut out: Vec<Option<T>> = Vec::new();
    out.resize_with(pending.len(), || None);
    let results = JoinUntil { pending, out, done: 0, deadline: Box::pin(tokio::time::sleep(timeout)) }.await;
    results.into_iter().map(|v| v.ok_or(())).collect()
}

/// Polls `indicators` concurrently under one aggregate deadline and aggregates
/// a readiness verdict: `200` all healthy, `207` any degraded, `503` on any
/// saturated, failed, or timed-out indicator.
///
/// `timeout_ms` is the total probe budget shared by every indicator; fast
/// indicators still report their own outcome when another one exhausts it.
pub async fn readiness_report(
    indicators: &[(&str, &dyn orion_contracts::HealthProbe)],
    timeout_ms: u64,
) -> (u16, String) {
    use orion_contracts::PoolHealthState;
    let mut worst = 200_u16;
    let mut parts: Vec<String> = Vec::new();
    let deadline = std::time::Duration::from_millis(timeout_ms.max(1));
    let outcomes = join_with_timeout(
        indicators.iter().map(|(_, indicator)| indicator.health()),
        deadline,
    )
    .await;
    for ((name, _), outcome) in indicators.iter().zip(outcomes) {
        let (code, state) = match outcome {
            Ok(Ok(pool)) => match pool.state {
                PoolHealthState::Healthy => (200_u16, "healthy"),
                PoolHealthState::Degraded => (207_u16, "degraded"),
                PoolHealthState::Saturated | _ => (503_u16, "saturated"),
            },
            Ok(Err(_err)) => (503_u16, "unavailable"),
            Err(()) => (503_u16, "unavailable"),
        };
        if code == 503 {
            worst = 503;
        } else if code == 207 && worst == 200 {
            worst = 207;
        }
        parts.push(format!("{name}={state}"));
    }
    (worst, parts.join(","))
}

/// Aggregates `readiness_verdict` verdicts under one shared probe deadline:
/// `200` all ok, `207` any degraded, `503` on any unhealthy, failed,
/// or timed-out indicator.
pub async fn readiness_report_indicators(
    indicators: &[(&str, &dyn orion_contracts::HealthProbe)],
    timeout_ms: u64,
) -> (u16, String) {
    aggregate_verdicts(
        indicators,
        std::time::Duration::from_millis(timeout_ms.max(1)),
        |indicator| indicator.readiness_verdict(),
    )
    .await
}

/// Aggregates `liveness_verdict` verdicts under one shared probe deadline.
pub async fn liveness_report_indicators(
    indicators: &[(&str, &dyn orion_contracts::HealthProbe)],
    timeout_ms: u64,
) -> (u16, String) {
    aggregate_verdicts(
        indicators,
        std::time::Duration::from_millis(timeout_ms.max(1)),
        |indicator| indicator.liveness_verdict(),
    )
    .await
}

async fn aggregate_verdicts<'a>(
    indicators: &[(&str, &'a dyn orion_contracts::HealthProbe)],
    deadline: std::time::Duration,
    pick: impl Fn(&'a dyn orion_contracts::HealthProbe) -> orion_contracts::BoxFuture<'a, Result<orion_contracts::HealthVerdict, orion_contracts::DomainError>>,
) -> (u16, String) {
    use orion_contracts::HealthVerdict;

    let mut worst = 200_u16;
    let mut parts: Vec<String> = Vec::new();
    let outcomes = join_with_timeout(indicators.iter().map(|(_, indicator)| pick(*indicator)), deadline).await;
    for ((name, _), outcome) in indicators.iter().zip(outcomes) {
        let (code, state) = match outcome {
            Ok(Ok(verdict)) => match verdict {
                HealthVerdict::Ok => (200_u16, "ok"),
                HealthVerdict::Degraded => (207_u16, "degraded"),
                _ => (503_u16, "unhealthy"),
            },
            Ok(Err(_)) | Err(()) => (503_u16, "unavailable"),
        };
        if code == 503 {
            worst = 503;
        } else if code == 207 && worst == 200 {
            worst = 207;
        }
        parts.push(format!("{name}={state}"));
    }
    (worst, parts.join(","))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct StubHealth {
        state: orion_contracts::PoolHealthState,
        fail: bool,
        hang: bool,
    }

    impl orion_contracts::HealthProbe for StubHealth {
        fn health(&self) -> orion_contracts::BoxFuture<'_, Result<orion_contracts::PoolHealth, orion_contracts::DomainError>> {
            Box::pin(async move {
                if self.hang {
                    futures_never_resolves().await;
                }
                if self.fail {
                    return Err(orion_contracts::DomainError::new(orion_contracts::ErrorKind::Internal, "PROBE_DOWN", "pool down"));
                }
                Ok(orion_contracts::PoolHealth { state: self.state, utilization_pct: 10 })
            })
        }
    }

    async fn futures_never_resolves() {
        core::future::pending::<()>().await;
    }

    #[tokio::test]
    async fn verdict_reports_aggregate_defaults_and_liveness() {
        let healthy = StubHealth { state: orion_contracts::PoolHealthState::Healthy, fail: false, hang: false };
        let degraded = StubHealth { state: orion_contracts::PoolHealthState::Degraded, fail: false, hang: false };
        let (ready, _) = readiness_report_indicators(&[("db", &healthy)], 100).await;
        assert_eq!(ready, 200, "default readiness derives from the healthy pool");
        let (partial, report) = readiness_report_indicators(&[("db", &healthy), ("cache", &degraded)], 100).await;
        assert_eq!(partial, 207, "default readiness derives degraded");
        assert!(report.contains("cache=degraded"), "verdict names rendered: {report}");
        let (live, _) = liveness_report_indicators(&[("db", &degraded)], 100).await;
        assert_eq!(live, 200, "default liveness is always ok");
    }

    #[test]
    fn version_json_wins_over_plain_metadata_only_on_admin() {
        use orion_mux::mux::{ProbeConfig, ProbeScope, ProbeState, ProtocolMux};

        let config = ProbeConfig::new()
            .with_version_metadata("plain-1.0")
            .with_version_json("{\"app\":\"orion\",\"version\":\"1\"}");
        let admin = ProtocolMux::handle_admin_probe_configured("/_version", ProbeState::Ready, ProbeScope::Admin, &config);
        assert_eq!(admin, Some((200, "{\"app\":\"orion\",\"version\":\"1\"}")), "json wins on admin");
        let public = ProtocolMux::handle_admin_probe_configured("/_version", ProbeState::Ready, ProbeScope::Public, &config);
        assert_eq!(public, None, "version never answers on the public listener");
    }

    #[tokio::test]
    async fn readiness_aggregates_health_degraded_and_timeout() {
        use orion_contracts::PoolHealthState;
        let healthy = StubHealth { state: PoolHealthState::Healthy, fail: false, hang: false };
        let degraded = StubHealth { state: PoolHealthState::Degraded, fail: false, hang: false };
        let failing = StubHealth { state: PoolHealthState::Healthy, fail: true, hang: false };
        let hanging = StubHealth { state: PoolHealthState::Healthy, fail: false, hang: true };
        let (all_ok, _) = readiness_report(&[("a", &healthy)], 100).await;
        assert_eq!(all_ok, 200);
        let (partial, _) = readiness_report(&[("a", &healthy), ("b", &degraded)], 100).await;
        assert_eq!(partial, 207);
        let (down, _) = readiness_report(&[("a", &healthy), ("b", &failing)], 100).await;
        assert_eq!(down, 503);
        let (slow, _) = readiness_report(&[("a", &hanging)], 20).await;
        assert_eq!(slow, 503);
        assert_eq!(readiness_report(&[], 20).await.0, 200);
    }

    #[test]
    fn probe_state_follows_cancellation() {
        let token = CancellationToken::new();
        assert_eq!(probe_state(&token), ProbeState::Ready);
        token.cancel();
        assert_eq!(probe_state(&token), ProbeState::Draining);
    }

    #[test]
    fn build_info_sets_version_metadata() {
        static INFO: orion_contracts::BuildInfo = orion_contracts::build_info!();
        let config = orion_mux::mux::ProbeConfig::new().with_build_info(&INFO);
        assert_eq!(config.version_metadata(), Some(INFO.version));
        assert_eq!(config.build_info(), Some(&INFO));
        let json = config.build_info_json().expect("json rendered");
        assert!(json.contains("\"version\""), "{json}");
    }

    #[test]
    fn invalid_hosts_are_rejected() {
        assert!(host_is_valid("api.example.test:8443"));
        assert!(!host_is_valid(""));
        assert!(!host_is_valid("invalid/redirect"));
        assert!(!host_is_valid("evil\u{202e}.test"));
    }

    #[tokio::test]
    async fn probe_routes_reflect_readiness_report_and_hide_version() {
        use orion_mux::mux::{ProbeScope, ProtocolMux};
        use orion_contracts::PoolHealthState;

        let healthy = StubHealth { state: PoolHealthState::Healthy, fail: false, hang: false };
        let degraded = StubHealth { state: PoolHealthState::Degraded, fail: false, hang: false };
        let failed = StubHealth { state: PoolHealthState::Healthy, fail: true, hang: false };
        let ok = readiness_report(&[("pool", &healthy)], 50).await.0;
        let partial = readiness_report(&[("pool", &degraded)], 50).await.0;
        let down = readiness_report(&[("pool", &failed)], 50).await.0;
        assert_eq!((ok, partial, down), (200, 207, 503), "readiness status classes");

        for (path, status, body) in [
            ("/_ready", ok, "ready"),
            ("/_health", partial, "degraded"),
            ("/_readiness", ok, "ready"),
            ("/_readiness", partial, "degraded"),
            ("/_readiness", down, "draining"),
        ] {
            let state = probe_state_from_status(status);
            assert_eq!(
                ProtocolMux::handle_admin_probe(path, state),
                Some((status, body)),
                "readiness path {path} with status {status}"
            );
        }
        for (path, body) in [("/_ping", "pong"), ("/_startup", "ok"), ("/_live", "ok")] {
            assert_eq!(
                ProtocolMux::handle_admin_probe(path, ProbeState::Draining),
                Some((200, body)),
                "liveness path {path}"
            );
        }
        assert_eq!(
            ProtocolMux::handle_admin_probe_private("/_version", ProbeState::Ready, ProbeScope::Public),
            None,
            "version hidden on public listener"
        );
        assert_eq!(
            ProtocolMux::handle_admin_probe_private("/_version", ProbeState::Ready, ProbeScope::Admin),
            None,
            "no version metadata injected by default"
        );
        let configured = orion_mux::mux::ProbeConfig::new().with_version_metadata("9.9.9-test");
        assert_eq!(
            ProtocolMux::handle_admin_probe_configured(
                "/_version",
                ProbeState::Ready,
                ProbeScope::Admin,
                &configured,
            ),
            Some((200, "9.9.9-test")),
            "injected version metadata visible on admin listener"
        );
        assert_eq!(
            ProtocolMux::handle_admin_probe_configured(
                "/_version",
                ProbeState::Ready,
                ProbeScope::Public,
                &configured,
            ),
            None,
            "injected version metadata stays hidden on the public listener"
        );
    }

    #[test]
    fn liveness_stays_independent_of_readiness() {
        use orion_mux::mux::{ProbeConfig, ProbeScope, ProtocolMux};

        let canonical = ProbeConfig::new();
        for state in [ProbeState::Ready, ProbeState::Draining] {
            for path in ["/_startup", "/_live"] {
                assert_eq!(
                    ProtocolMux::handle_admin_probe_configured(
                        path,
                        state,
                        ProbeScope::Public,
                        &canonical
                    ),
                    Some((200, "ok")),
                    "liveness {path} stays independent of readiness {state:?}"
                );
            }
        }
        assert_eq!(
            ProtocolMux::handle_admin_probe_configured(
                "/_ready",
                ProbeState::Ready,
                ProbeScope::Public,
                &canonical
            ),
            Some((200, "ready"))
        );
        assert_eq!(
            ProtocolMux::handle_admin_probe_configured(
                "/_ready",
                ProbeState::Draining,
                ProbeScope::Public,
                &canonical
            ),
            Some((503, "draining")),
            "readiness follows shutdown state"
        );
    }

    #[test]
    fn disabled_probes_fall_through_to_404() {
        use orion_mux::mux::{ProbeConfig, ProbeKind, ProbeScope, ProtocolMux};

        let disabled = ProbeConfig::new()
            .with(ProbeKind::Startup, None)
            .with(ProbeKind::Live, None);
        for path in ["/_startup", "/_live"] {
            assert_eq!(
                ProtocolMux::handle_admin_probe_configured(
                    path,
                    ProbeState::Ready,
                    ProbeScope::Public,
                    &disabled
                ),
                None,
                "disabled probe {path} falls through to 404"
            );
        }
    }

    #[test]
    fn overridden_routes_answer_and_old_paths_are_gone() {
        use orion_mux::mux::{ProbeConfig, ProbeKind, ProbeScope, ProtocolMux};

        let renamed = ProbeConfig::new()
            .with(ProbeKind::Startup, Some("/__boot"))
            .with(ProbeKind::Live, Some("/__alive"))
            .with(ProbeKind::Ready, Some("/__up"));
        assert_eq!(
            ProtocolMux::handle_admin_probe_configured(
                "/__boot",
                ProbeState::Draining,
                ProbeScope::Public,
                &renamed
            ),
            Some((200, "ok")),
            "overridden startup route answers"
        );
        assert_eq!(
            ProtocolMux::handle_admin_probe_configured(
                "/__alive",
                ProbeState::Draining,
                ProbeScope::Public,
                &renamed
            ),
            Some((200, "ok")),
            "overridden liveness route answers"
        );
        assert_eq!(
            ProtocolMux::handle_admin_probe_configured(
                "/__up",
                ProbeState::Degraded,
                ProbeScope::Public,
                &renamed
            ),
            Some((207, "degraded")),
            "overridden readiness route answers"
        );
        assert_eq!(
            ProtocolMux::handle_admin_probe_configured(
                "/_startup",
                ProbeState::Ready,
                ProbeScope::Public,
                &renamed
            ),
            None,
            "old startup route is gone after override"
        );
    }

    #[test]
    fn version_stays_admin_only_under_override() {
        use orion_mux::mux::{ProbeConfig, ProbeKind, ProbeScope, ProtocolMux};

        let hijack = ProbeConfig::new()
            .with(ProbeKind::Live, Some("/_version"))
            .with_version_metadata("2.0.0-override");
        assert_eq!(
            ProtocolMux::handle_admin_probe_configured(
                "/_version",
                ProbeState::Ready,
                ProbeScope::Public,
                &hijack
            ),
            None,
            "version stays hidden on public listener under override"
        );
        assert_eq!(
            ProtocolMux::handle_admin_probe_configured(
                "/_version",
                ProbeState::Ready,
                ProbeScope::Admin,
                &hijack
            ),
            Some((200, "2.0.0-override")),
            "injected version stays visible only on the admin listener"
        );
    }
}
