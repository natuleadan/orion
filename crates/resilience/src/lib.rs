//! Zero-dependency resilience primitives for Orion.

#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod batch;
pub mod breaker;
pub mod concurrency;
pub mod error;
pub mod policy;
pub mod quota;
pub mod timer;

pub use batch::BatchExecutor;
pub use breaker::{BreakerObserver, TripPhase, CallOutcome, TripGate};
pub use policy::{FailurePolicy, decide};
pub use concurrency::{
    Bulkhead, BulkheadPermit, LoadShedder, RetryPolicy, TimeoutClass, TimeoutPolicy, with_fallback,
};
pub use error::ResilienceError;
pub use quota::{
    BandwidthQuota, BruteForceProtector, IdempotencyGuard, IdempotencyKey, IdempotencyPermit,
    RateLimiter, ReconnectStateMachine, StreamBackpressure, StreamMemoryBudget,
};
pub use timer::DeadlineWheel;
