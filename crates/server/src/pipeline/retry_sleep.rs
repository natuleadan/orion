//! Retry backoff sleep shared by the pipeline retry loop (see `super`).

/// Consults the retry predicate for a failed attempt and sleeps
/// the computed backoff in slices of at most 10 ms, abandoning the
/// wait when `token` is cancelled. Returns `Some(())` when the
/// caller should retry, `None` when it should stop.
pub(super) async fn retry_backoff_sleep(
    pipeline: &super::Pipeline,
    failure_status: u16,
    attempt: u32,
    method: &str,
    token: &orion_contracts::CancellationToken,
    now_ms: u64,
) -> Option<()> {
    let predicate = pipeline
        .retry_predicate
        .clone()
        .unwrap_or_else(|| orion_resilience::idempotent_only(orion_resilience::server_status_predicate()));
    let method_class = orion_resilience::method_class_for(method);
    let allowed = predicate.should_retry(&orion_resilience::RetryContext {
        signal: orion_resilience::RetrySignal::Status(failure_status),
        method_class,
    });
    let entropy = now_ms ^ u64::from(attempt).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ u64::from(failure_status);
    let delay_ms = pipeline
        .retry
        .as_ref()
        .filter(|_| allowed)
        .and_then(|policy| policy.delay_for_attempt_with_entropy(attempt, entropy))?;
    let mut remaining = delay_ms;
    while remaining > 0 {
        if token.is_cancelled() {
            return None;
        }
        let step = remaining.min(10);
        tokio::time::sleep(std::time::Duration::from_millis(step)).await;
        remaining -= step;
    }
    if token.is_cancelled() { None } else { Some(()) }
}
