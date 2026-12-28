#![doc = include_str!("../README.md")]

#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod error_pressure_breaker;
pub mod pressure_shedder;
pub mod batch;
pub mod bloom;
#[cfg(feature = "cache")]
mod cache_index;
#[cfg(feature = "cache")]
pub mod cache_lru;
#[cfg(feature = "cache")]
pub mod cache_sketch;
#[cfg(feature = "cache")]
pub mod cache_wtinylfu;
#[cfg(all(feature = "cache", feature = "std"))]
pub mod cache_sharded;
#[cfg(feature = "sketches")]
pub mod sketches;
#[cfg(feature = "trie")]
pub mod trie;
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
pub mod backoff_runner;
pub mod backoff_schedule;
#[cfg(target_has_atomic = "64")]
pub mod retry_budget;
pub mod quota;
#[cfg(target_has_atomic = "ptr")]
pub mod quota_lease;
pub mod quota_rational;
pub mod quota_token;
pub mod quota_gcra;
#[cfg(target_has_atomic = "64")]
pub mod quota_gcra_atomic;
#[cfg(feature = "std")]
pub mod quota_sharded;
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
#[cfg(feature = "cache")]
pub use cache_lru::{BoundedLru, CacheStats};
#[cfg(feature = "cache")]
pub use cache_sketch::FrequencySketch;
#[cfg(feature = "cache")]
pub use cache_wtinylfu::{BoundedCache, BoundedCacheConfig, EvictionPolicy};
#[cfg(all(feature = "cache", feature = "std"))]
pub use cache_sharded::ShardedBoundedCache;
#[cfg(feature = "sketches")]
pub use sketches::{CountMinSketch, CuckooFilter, HyperLogLog, KllSketch, SketchError};
#[cfg(feature = "trie")]
pub use trie::{RadixMap, RadixSet};
#[cfg(target_has_atomic = "64")]
pub use bloom::AtomicBloomFilter;
pub use batching::{ByteBatcher, IntervalGate};
pub use consistent_hash::ConsistentHash;
pub use ring::Ring;
pub use bucket_window::BucketWindow;
#[cfg(feature = "std")]
pub use single_flight::{FlightOutcome, ShardedSingleFlight, SingleFlight};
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
pub use backoff_schedule::{
    BackoffPlan, BackoffRunner, BackoffStage, BackoffStep, DelayCurve, JitterKind,
    MAX_BACKOFF_STAGES, PlanError,
};
#[cfg(target_has_atomic = "64")]
pub use retry_budget::RetryAllowance;
pub use quota_rational::{PacingBucket, PacingOutcome, PacingTicket, RationalRate};
pub use quota_token::{BurstTokens, TokenBucketLimiter, TokensPerSecond};
#[cfg(target_has_atomic = "ptr")]
pub use quota_lease::{ConcurrentQuota, QuotaLease};
pub use quota::SlidingWindowLimiter;
pub use quota_gcra::{
    DEFAULT_MAX_TRACKED_KEYS, EmissionIntervalMs, GcraBurst, GcraDecision, GcraLimiter,
    GcraPolicy, GcraRejection,
};
#[cfg(target_has_atomic = "64")]
pub use quota_gcra_atomic::AtomicGcra;
#[cfg(feature = "std")]
pub use quota_sharded::ShardedGcra;
pub use timer::DeadlineWheel;
