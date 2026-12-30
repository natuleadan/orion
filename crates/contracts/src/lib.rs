#![doc = include_str!("../README.md")]

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod audit;
pub mod context;
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub mod context_cancel;
pub mod decimal;
pub mod endpoint;
pub use endpoint::{EndpointContract, EndpointMethod};
#[path = "decimal_wide.rs"]
mod decimal_wide;
#[path = "decimal_parse.rs"]
mod decimal_parse;
#[path = "decimal_alloc.rs"]
mod decimal_alloc;
#[cfg(feature = "slot-map")]
pub mod slot_map;
#[cfg(feature = "semver")]
pub mod semver;
#[cfg(feature = "semver")]
pub mod semver_req;
pub mod error;
#[cfg(feature = "alloc")]
pub mod inline_vec;
pub mod limits;
pub mod log_level;
#[cfg(any(target_has_atomic = "64", feature = "std"))]
pub mod metrics;
#[cfg(any(target_has_atomic = "64", feature = "std"))]
pub mod metrics_slo;
#[cfg(feature = "alloc")]
pub mod metrics_summary;
#[cfg(all(feature = "alloc", any(target_has_atomic = "64", feature = "std")))]
pub mod metrics_text;
#[cfg(all(feature = "alloc", feature = "std"))]
pub mod metrics_registry;
#[cfg(any(target_has_atomic = "64", feature = "std"))]
pub mod observe;
pub mod pagination;
pub mod patch;
pub mod ports;
#[cfg(feature = "alloc")]
pub mod principal;
#[cfg(feature = "alloc")]
pub mod pubsub;
#[cfg(feature = "alloc")]
pub use pubsub::BusMessage;
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub mod kv_port;
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub use kv_port::{ByteKvStore, KvConnectionPort};
pub use build_info::BuildInfo;
pub use secret::{Redacted, Secret};
#[cfg(feature = "alloc")]
pub use secret::SecretText;
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub use pubsub::PubSubPort;
pub mod protocol;
pub mod status_codes;
pub mod build_info;
pub mod secret;
pub mod schema;
pub mod types;
pub mod uuid_seq;
pub mod validation;

#[cfg(any(test, feature = "test-util"))]
pub mod test_util;

#[cfg(feature = "alloc")]
pub use inline_vec::InlineVec;
#[cfg(feature = "slot-map")]
pub use slot_map::{SlotKey, SlotMap};
#[cfg(feature = "semver")]
pub use semver::{SemVer, SemVerError};
#[cfg(feature = "semver")]
pub use semver_req::{MAX_SEMVER_COMPARATORS, SemVerComparator, SemVerOp, SemVerReq};
pub use decimal::RoundingMode;
pub use uuid_seq::UuidV7Sequence;
pub use audit::{SecurityAuditEvent, SecurityAuditKind};
pub use context::{Clock, CorrelationId, EntropySource, MonotonicClockPort, ProjectionRole, ReadConsistency, TenantScope, TransportKind};
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub use context::{CallContext, CancellationToken};
#[cfg(any(target_has_atomic = "64", feature = "std"))]
pub use context::PortableAtomicU64;
pub use error::{DomainError, DomainErrorExt, ErrorKind, ErrorText, RpcErrorClass, error_codes};
pub use limits::{ByteQuota, KeysetCursor, MAX_OFFSET, MaxBytes, Offset64, PageRequest};
pub use log_level::LogLevel;
pub use pagination::{CursorEnvelope, PageEnvelope};
#[cfg(feature = "alloc")]
pub use principal::AuthPrincipal;
#[cfg(any(target_has_atomic = "64", feature = "std"))]
pub use metrics::{
    HTTP_ENDPOINT_STATUS_TOTAL, HTTP_ERRORS_TOTAL, HTTP_REQUEST_DURATION_SECONDS,
    HTTP_REQUESTS_IN_FLIGHT, AccessLogMode, DurationHistogram, DurationHistogramSnapshot,
    ResponseTimeHeaderMode,
    HttpErrorCounter, RedMetrics, RedSnapshot, StatusClass, StatusClassSnapshot,
    duration_histogram_snapshot, duration_histograms_by_class, http_errors_total, record_http_error,
    disable_red_recording, enable_red_recording, record_red, record_red_micros, red_recording_enabled,
    red_snapshot,
    requests_in_flight, requests_in_flight_enter, requests_in_flight_exit, status_class_snapshot,
};
#[cfg(all(feature = "alloc", feature = "std"))]
pub use metrics_registry::{MAX_TOTAL_SERIES, MetricCounter, MetricGauge, MetricHistogram, InstrumentCatalog};
#[cfg(all(feature = "alloc", any(target_has_atomic = "64", feature = "std")))]
pub use metrics_text::{
    HTTP_DURATION_MS_TOTAL, HTTP_REQUESTS_TOTAL, HTTP_SERVER_ERRORS_TOTAL, render_prometheus_text,
    render_prometheus_text_with_status_classes,
};
#[cfg(any(target_has_atomic = "64", feature = "std"))]
pub use metrics_slo::{SloReport, error_budget};
#[cfg(feature = "alloc")]
pub use metrics_summary::{BoundedSummary, SUMMARY_BUCKET_BOUNDS_MS};
#[cfg(any(target_has_atomic = "64", feature = "std"))]
pub use observe::{
    RED_SHARDS, SPAN_EXPORT_FAILURES_TOTAL, UNMATCHED_TOTAL, SampleRate, ShardedRedMetrics,
    SingleHandleGuard, TraceContext, UnmatchedCounter, record_unmatched, unmatched_total,
};
pub use patch::Patch;
#[cfg(feature = "alloc")]
pub use ports::BoxFuture;
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub use ports::{
    AssetStore, AsyncTimerPort, BoundedChunkSink, CacheStore, DistributedLockPort, ErrorTranslator, HealthProbe, HealthVerdict,
    IdempotencyStore, StoredIdempotencyReplay, EmailMessage, EmailPort, DistributedQueuePort, JobQueuePort, QueueMessage, OperationCall, OperationInvoker,
    OperationOutput,
    OutboundGrpcPort, OutboundHttpPort, OutboundSsePort, OutboundWssPort,
    RateLimitStore, ResponseChunkSink, StreamedOperationHead, StreamingOperationInvoker, TaskSpawnerPort, UnitOfWork,
};
pub use ports::{
    Decoder, Encoder, LogSink, PoolHealth, PoolHealthState, RecordDecode, RecordEncode, SyncRunner,
};
#[cfg(feature = "alloc")]
pub use protocol::CapabilityManifest;
pub use protocol::{
    MAX_CHUNK_BYTES, MIN_CHUNK_BYTES, PeerCredentials, Priority, ProtocolVersion, StreamFrame,
    StreamFrameHeader, StreamFrameKind, WireFlags, validate_chunk_len,
};
pub use schema::{
    DescribeSchema, FieldDescriptor, ParamKind, Presence, PrimitiveKind, SchemaDescriptor, SchemaNode,
    Sensitivity, UnknownFieldsPolicy, VariantDescriptor,
};
pub use types::{Decimal, Timestamp, Uuid};
pub use validation::{Constraint, DecodedStr, ValidationFailure};
