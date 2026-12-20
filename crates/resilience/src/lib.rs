//! Zero-dependency resilience primitives for Orion.

#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod error_pressure_breaker;
pub mod pressure_shedder;
pub mod batch;
pub mod bloom;
pub mod batching;
pub mod consistent_hash;
pub mod ring;
pub mod breaker;
pub mod concurrency;
pub mod error;
pub mod idempotency;
pub mod pair_choice;
pub mod policy;
pub mod quota;
pub mod quota_token;
pub mod quota_gcra;
pub mod bucket_window;
#[cfg(feature = "std")]
pub mod single_flight;
pub mod timer;

pub use adaptive_breaker::ErrorPressureBreaker;
pub use adaptive_shedder::{PressureShedder, ShedDecision};
pub use batch::BatchExecutor;
pub use breaker::{BreakerObserver, TripPhase, CallOutcome, TripGate, TumblingPolicy};
#[cfg(target_has_atomic = "ptr")]
pub use breaker::TransitionCounter;
pub use p2c::{EndpointOutcome, PairChoiceBalancer};
pub use bloom::BloomFilter;
pub use chunk::{ByteBatcher, IntervalGate};
pub use consistent_hash::ConsistentHash;
pub use ring::Ring;
pub use rolling_window::BucketWindow;
#[cfg(feature = "std")]
pub use single_flight::{FlightOutcome, SingleFlight};
pub use policy::{FailurePolicy, decide};
#[cfg(target_has_atomic = "ptr")]
pub use concurrency::{Bulkhead, BulkheadPermit};
pub use concurrency::{LoadShedder, RetryPolicy, TimeoutClass, TimeoutPolicy, with_fallback};
pub use error::ResilienceError;
pub use idempotency::{
    IdempotencyGuard, IdempotencyKey, IdempotencyLeasePeek, IdempotencyPermit, IdempotentReplay,
};
pub use quota::{
    AlignedPeriodLimiter, BandwidthQuota, BruteForceProtector, GIB_PER_SEC, RateLimitDimension,
    RateLimiter, ReconnectStateMachine, Reloadable, ScopedBandwidthQuota, StreamBackpressure,
    StreamMemoryBudget, UNLIMITED_BANDWIDTH,
};
pub use quota_token::{BurstTokens, TokenBucketLimiter, TokensPerSecond};
pub use quota::SlidingWindowLimiter;
pub use quota_gcra::{EmissionIntervalMs, GcraBurst, GcraDecision, GcraLimiter, GcraPolicy, GcraRejection};
pub use timer::DeadlineWheel;
