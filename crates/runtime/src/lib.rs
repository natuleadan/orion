#![doc = include_str!("../README.md")]

#[cfg(feature = "cache")]
pub mod bloom;
#[cfg(feature = "cache")]
pub mod cache;
#[cfg(feature = "cache")]
pub mod cache_cluster;
#[cfg(feature = "cache")]
pub mod cache_loading;
#[cfg(feature = "cache")]
pub mod load_flights;
pub mod cgroup;
pub mod cgroup_monitor;
pub mod in_flight;
pub mod semaphore;
pub mod single_flight;
#[cfg(all(feature = "work", feature = "events"))]
pub mod audit;
#[cfg(all(feature = "work", feature = "events"))]
pub mod audit_bridge;
#[cfg(all(feature = "work", feature = "events"))]
pub mod dns_guard;
pub mod channels;
pub mod live_config;
pub mod watch_port;
pub mod stream_ops;
pub mod console_log_sink;
pub mod multi_log_sink;
pub mod cron;
pub mod cron_next;
pub mod deterministic;
#[cfg(feature = "toml-config")]
pub mod config;
pub mod error;
#[cfg(feature = "events")]
pub mod events;
#[cfg(feature = "events")]
pub mod message_router;
#[cfg(feature = "events")]
pub mod typed_topic;
pub mod hooks;
#[cfg(feature = "work")]
pub mod job_events;
#[cfg(feature = "work")]
pub mod job_shared;
#[cfg(feature = "work")]
pub mod jobs_callback;
#[cfg(feature = "work")]
pub mod jobs;
#[cfg(feature = "work")]
pub mod job_store;
pub mod kv;
pub mod bounded_log_sink;
pub mod contextual_log_sink;
pub mod filtered_log_sink;
pub mod log_rotate;
pub mod ring_log_sink;
pub mod pubsub_inmemory;
pub mod stores;
pub mod startup_metrics;
pub mod typed_bus;
pub mod typed_req_reply;
pub mod typed_kv;
pub mod lifecycle;
pub mod services;
pub use services::{ManagedComponent, ComponentRegistry};
pub mod pipeline_chain;
#[cfg(feature = "parallel")]
pub mod parallel;
#[cfg(feature = "scheduler")]
pub mod scheduler;
pub mod saga;
pub mod cqrs;
pub mod distributed_queue;
#[cfg(feature = "scheduler")]
pub mod scheduler_publish;
#[cfg(feature = "scheduler")]
pub mod scheduler_interval;

#[cfg(feature = "cache")]
pub use cache_cluster::ClusterCacheStore;
#[cfg(feature = "cache")]
pub use cache::{
    BloomFilter, ByteKvCacheStore, CacheControlDirectives, CacheRead, HttpCacheKey, HttpCacheMetadata, InMemoryByteKvStore,
    InMemoryCacheStore, TieredCache, apply_ttl_jitter, cache_read_bypassed,
    effective_cache_ttl_ms, is_cacheable_status, is_http_response_cacheable, parse_cache_control,
    vary_blocks_storage,
};
pub use cgroup::{CgroupMemory, address_space_headroom_bytes, discover_memory, read_cgroup_limit, vm_rss_bytes};
pub use semaphore::{BoundedSemaphore, SemaphorePermit};
pub use single_flight::SingleFlight;
#[cfg(all(feature = "work", feature = "events"))]
pub use audit::SecurityAuditLog;
#[cfg(all(feature = "work", feature = "events"))]
pub use audit_bridge::AuditBridge;
#[cfg(all(feature = "work", feature = "events"))]
pub use dns_guard::{ProxyUpstreamPolicy, validate_resolved, validate_resolved_policy};
pub use channels::{
    CronExpr, LatestValueChannel, QueuePolicy, SeqReconciler, TwoLaneQueue, fuzz_parse_cron,
};
pub use error::RuntimeError;
pub use orion_contracts::PortableAtomicU64;
pub use orion_contracts::{
    AccessLogMode, HTTP_ENDPOINT_STATUS_TOTAL, RedMetrics, RedSnapshot, StatusClass, record_red,
    red_snapshot,
};
#[cfg(feature = "events")]
pub use events::{BusEvent, SlowConsumerPolicy, SubscriptionId, TopicBus, matches_topic_pattern};
#[cfg(feature = "events")]
pub use message_router::{
    EventPatternHandler, MessagePatternHandler, MessagePatternRouter, RpcErrorMapper,
};
pub use hooks::{
    ALL_HOOKS, DynamicModuleLoader, HookEvent, HookFailure, HookFault, HookRegistry,
    IsolationReport, PRE_READY_STARTUP_HOOKS, ExtensionCatalog, STARTUP_HOOKS,
    SHUTDOWN_HOOKS, SystemClock,
};
#[cfg(feature = "work")]
pub use job_events::JobEventBroker;
#[cfg(feature = "work")]
pub use job_shared::SharedJobQueue;
#[cfg(feature = "work")]
pub use jobs::{JobLane, JobQueue, JobRecord, JobStatus, JobStatusEvent};
#[cfg(feature = "work")]
pub use job_store::{InMemoryJobStore, JobStorePort};
pub use kv::{InMemoryKvConnection, KvRateLimitAdapter};
pub use pubsub_inmemory::InMemoryPubSub;
pub use typed_bus::{
    BytesCodec, EventCodec, PayloadValidator, TypedBusHook, TypedConsumer, TypedMessage,
    TypedProducer, TypedPushWorker, TypedRequestReply,
};
pub use typed_kv::TypedKv;
#[cfg(feature = "cache")]
pub use kv::KvCacheAdapter;
pub use stores::{InMemoryIdempotencyStore, InMemoryRateLimitStore, SingleNodeLock};
pub use startup_metrics::{StartupCostReport, measure_startup_costs};
pub use lifecycle::{
    BootFailureKind, CulpritEdge, GuardRef, LifecycleEvent, ModuleCondition, ModuleGraph, OrionPlugin, PartialBootGraph, PipelineStage, ExtensionFault,
    ProviderInventoryEntry, ProviderVitalEntry, RequestId, ProviderCatalog, MAX_REQUEST_CACHE, Scope,
};
pub use pipeline_chain::{
    CANONICAL_STAGES, ChainDecision, SkipRule, SkipStage, StageChain, skip_prefix_matches,
};
#[cfg(feature = "parallel")]
pub use parallel::{MapReduceOutcome, ParallelExecutor};
#[cfg(feature = "scheduler")]
pub use scheduler::{OverlapPolicy, Scheduler, StdThreadTimer, cron_matches_utc};
pub use cqrs::{Command, CommandBus, CommandHandler, Query, QueryBus, QueryHandler};
pub use live_config::{ConfigListener, ConfigSourcePort, LiveConfig};
pub use watch_port::{
    InMemoryWatchSource, WatchEvent, WatchReceiver, WatchSourcePort, drain_watch,
    pump_watch_to_live_config,
};
pub use bounded_log_sink::BoundedLogSink;
pub use contextual_log_sink::ContextualLogSink;
pub use filtered_log_sink::{LogFilterLevel, LogFilterRule, LogFilterSpec, PrefixFilterLogSink};
pub use log_rotate::{LogSyncMode, RotatingFileLogSink};
pub use ring_log_sink::{MAX_RING_LOG_CAPACITY, RingLogSink};
pub use multi_log_sink::MultiLogSink;
pub use console_log_sink::ConsoleLogSink;
pub use stream_ops::{Chunked, Distinct, StreamOpsExt};
pub use distributed_queue::InMemoryDistributedQueue;
pub use saga::{Saga, SagaError, SagaStep};
#[cfg(feature = "scheduler")]
pub use scheduler_publish::CronPublisher;
#[cfg(feature = "scheduler")]
pub use scheduler_interval::{IntervalJob, MissedTickPolicy};
#[cfg(feature = "cache")]
pub use load_flights::LoadFlights;
#[cfg(feature = "cache")]
pub use cache_loading::{LoadError, LoadingCache, LoadingCacheConfig, LoadingOutcome, LoadingStats};
pub use cron_next::CronMask;
pub use cgroup_monitor::CgroupMemoryMonitor;
pub use in_flight::{ActiveOperation, InFlightGuard, InFlightTracker};
