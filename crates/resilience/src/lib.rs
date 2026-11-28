//! Zero-dependency resilience primitives for Orion.

#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod breaker;
pub mod error;
pub mod quota;

pub use breaker::{BreakerObserver, TripPhase, CallOutcome, TripGate};
pub use error::ResilienceError;
pub use quota::{
    BandwidthQuota, BruteForceProtector, IdempotencyGuard, RateLimiter, ReconnectStateMachine,
    StreamMemoryBudget,
};
