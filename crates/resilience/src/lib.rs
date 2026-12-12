//! Zero-dependency resilience primitives for Orion.

#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod batch;
pub mod breaker;
pub mod concurrency;
pub mod error;
pub mod idempotency;
pub mod policy;
pub mod quota;
pub mod quota_token;
pub mod quota_gcra;
pub mod timer;

pub use batch::BatchExecutor;
pub use breaker::{BreakerObserver, TripPhase, CallOutcome, TripGate};
#[cfg(target_has_atomic = "ptr")]
pub use breaker::TransitionCounter;
pub use policy::{FailurePolicy, decide};
#[cfg(target_has_atomic = "ptr")]
pub use concurrency::{Bulkhead, BulkheadPermit};
pub use concurrency::{LoadShedder, RetryPolicy, TimeoutClass, TimeoutPolicy, with_fallback};
pub use error::ResilienceError;
pub use idempotency::{IdempotencyGuard, IdempotencyKey, IdempotencyPermit, IdempotentReplay};
pub use quota::{
    BandwidthQuota, BruteForceProtector, GIB_PER_SEC, RateLimitDimension, RateLimiter,
    ReconnectStateMachine, Reloadable, ScopedBandwidthQuota, StreamBackpressure, StreamMemoryBudget,
    UNLIMITED_BANDWIDTH,
};
pub use quota_token::{BurstTokens, TokenBucketLimiter, TokensPerSecond};
pub use quota::SlidingWindowLimiter;
pub use quota_gcra::{EmissionIntervalMs, GcraBurst, GcraDecision, GcraLimiter, GcraPolicy, GcraRejection};
pub use timer::DeadlineWheel;
