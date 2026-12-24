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
#[cfg(target_has_atomic = "ptr")]
pub mod retry_predicate;
pub mod quota;
pub mod quota_token;
pub mod quota_gcra;
pub mod bucket_window;
#[cfg(feature = "std")]
pub mod single_flight;
pub mod timer;

pub use error_pressure_breaker::ErrorPressureBreaker;
pub use pressure_shedder::{PressureShedder, ShedDecision};
pub use batch::{BatchDrain, BatchExecutor, FlushReason};
pub use breaker::{BreakerObserver, CallOutcome, ProbeLease, TripGate, TripPhase, TumblingPolicy};
#[cfg(target_has_atomic = "ptr")]
pub use breaker::TransitionCounter;
pub use pair_choice::{EndpointOutcome, PairChoiceBalancer, PairPolicy};
pub use bloom::BloomFilter;
pub use batching::{ByteBatcher, IntervalGate};
pub use consistent_hash::ConsistentHash;
pub use ring::Ring;
pub use bucket_window::BucketWindow;
#[cfg(feature = "std")]
pub use single_flight::{FlightOutcome, SingleFlight};
pub use policy::{FailurePolicy, decide};
#[cfg(target_has_atomic = "ptr")]
pub use concurrency::{Bulkhead, BulkheadPermit};
pub use concurrency::{LoadShedder, RetryPolicy, TimeoutClass, TimeoutPolicy, with_fallback};
#[cfg(target_has_atomic = "ptr")]
pub use retry_predicate::{
    RetryContext, RetryMethodClass, RetryPredicate, RetryPredicateFn, RetrySignal, any_failure_predicate,
    idempotent_only, method_class_for, server_error_status_predicate, server_status_predicate, transport_kinds_predicate,
};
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
