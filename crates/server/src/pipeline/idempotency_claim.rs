//! Idempotency claim and bounded wait for [`super::Pipeline`].

use orion_contracts::{DomainError, OperationOutput};
use orion_resilience::IdempotentReplay;

use super::Pipeline;
use super::stages::now_millis;

impl Pipeline {
pub(super) async fn claim_idempotency(&mut self, key: &str, fingerprint: &[u8; 32], now_ms: u64, cancellation: &orion_contracts::CancellationToken) -> Result<Option<IdempotentReplay>, DomainError> {
    let first = {
        let Some(shared) = self.idempotency.as_mut() else {
            return Ok(None);
        };
        shared.lock().acquire_replay(key, *fingerprint, now_ms)
    };
    match first {
        Ok(outcome) => Ok(outcome),
        Err(orion_resilience::ResilienceError::IdempotencyInFlight) => {
            self.wait_for_idempotent_replay(key, fingerprint, cancellation).await
        }
        Err(error) => Err(DomainError::from(error)),
    }
}
/// Bounded wait for an in-flight claim owned by a concurrent request:
/// polls the guard every 5 ms until completion, lease expiry, or
/// cancellation. Deadline is the in-flight lease expiry from `peek`.
async fn wait_for_idempotent_replay(&mut self, key: &str, fingerprint: &[u8; 32], cancellation: &orion_contracts::CancellationToken) -> Result<Option<IdempotentReplay>, DomainError> {
    enum Poll {
        Completed(Result<Option<IdempotentReplay>, DomainError>),
        Waiting,
        Done,
    }
    loop {
        if cancellation.is_cancelled() {
            return Err(super::stages::cancelled());
        }
        let now_ms = now_millis();
        let poll = {
            let Some(shared) = self.idempotency.as_mut() else {
                return Ok(None);
            };
            let mut guard = shared.lock();
            match guard.peek_lease(key, now_ms) {
                Some(peek) if peek.completed => {
                    Poll::Completed(guard.acquire_replay(key, *fingerprint, now_ms).map_err(DomainError::from))
                }
                Some(peek) if now_ms < peek.expires_at_ms => Poll::Waiting,
                _ => Poll::Done,
            }
        };
        match poll {
            Poll::Completed(result) => return result,
            Poll::Done => {
                return Err(DomainError::from(orion_resilience::ResilienceError::IdempotencyInFlight));
            }
            Poll::Waiting => {}
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}
pub(super)fn complete_idempotency(&mut self, key: &str, fingerprint: &[u8; 32], output: &OperationOutput, now_ms: u64) {
    if let Some(shared) = self.idempotency.as_mut() {
        shared.lock().complete_replay(
            key,
            *fingerprint,
            IdempotentReplay {
                status: output.status,
                payload: output.payload.clone(),
                metadata: output.metadata.clone(),
            },
            now_ms,
        );
    }
}
/// Releases an in-flight lease without storing a response (error path).
pub(super)fn release_idempotency(&mut self, key: &str) {
    if let Some(shared) = self.idempotency.as_mut() {
        shared.lock().release(key);
    }
}
}
