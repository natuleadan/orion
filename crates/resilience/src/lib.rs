//! Zero-dependency resilience primitives for Orion.

#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod breaker;
pub mod concurrency;
pub mod error;
pub mod quota;

pub use breaker::{BreakerObserver, TripPhase, CallOutcome, TripGate};
pub use concurrency::{
    Bulkhead, BulkheadPermit, LoadShedder, RetryPolicy, TimeoutClass, TimeoutPolicy, with_fallback,
};
pub use error::ResilienceError;
pub use quota::{
    BandwidthQuota, BruteForceProtector, IdempotencyGuard, RateLimiter, ReconnectStateMachine,
    StreamBackpressure, StreamMemoryBudget,
};
