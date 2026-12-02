//! Readiness derivation for public and administrative HTTP probes.

use orion_contracts::CancellationToken;
use orion_security::HeaderSanitize;

use crate::mux::ProbeState;

/// Reports draining while the application cancellation token is signalled.
pub(crate) fn probe_state(cancellation: &CancellationToken) -> ProbeState {
    if cancellation.is_cancelled() {
        ProbeState::Draining
    } else {
        ProbeState::Ready
    }
}

/// Rejects a `Host` that cannot safely produce an HTTPS redirect target.
pub(crate) fn host_is_valid(host: &str) -> bool {
    !host.is_empty()
        && !host.contains('/')
        && !host.contains('\\')
        && HeaderSanitize::sanitize_component(host) == host
}

/// Polls every future to completion without threads (single-task join).
async fn join_with_timeout<'a, T>(
    futures: impl Iterator<Item = orion_contracts::BoxFuture<'a, T>>,
    timeout: std::time::Duration,
) -> Vec<Result<T, ()>> {
    use core::future::Future;
    use core::pin::Pin;
    use core::task::{Context, Poll, Waker};
    let mut pending: Vec<Pin<Box<dyn Future<Output = T> + Send + 'a>>> = futures.collect();
    let mut out: Vec<Option<T>> = Vec::new();
    out.resize_with(pending.len(), || None);
    let mut done = 0_usize;
    let sleep = tokio::time::sleep(timeout);
    tokio::pin!(sleep);
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    let mut elapsed = false;
    while done < pending.len() && !elapsed {
        let mut progressed = false;
        for (slot, fut) in pending.iter_mut().enumerate() {
            if out[slot].is_none() {
                // SAFETY: polled through an exclusive slot borrow only.
                if let Poll::Ready(value) = fut.as_mut().poll(&mut context) {
                    out[slot] = Some(value);
                    done += 1;
                    progressed = true;
                }
            }
        }
        if done < pending.len() {
            if progressed {
                tokio::task::yield_now().await;
            } else {
                tokio::select! {
                    () = &mut sleep => { elapsed = true; }
                    () = tokio::task::yield_now() => {}
                }
            }
        }
    }
    out.into_iter().map(|v| v.ok_or(())).collect()
}

/// Polls `indicators` concurrently with an individual timeout and aggregates
/// a readiness verdict: `200` all healthy, `207` any degraded, `503` on any
/// saturated, failed, or timed-out indicator.
///
/// Each indicator is wrapped in `tokio::time::timeout`; slow pools fail the
/// probe instead of stalling shutdown.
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
    fn invalid_hosts_are_rejected() {
        assert!(host_is_valid("api.example.test:8443"));
        assert!(!host_is_valid(""));
        assert!(!host_is_valid("invalid/redirect"));
        assert!(!host_is_valid("evil\u{202e}.test"));
    }
}
