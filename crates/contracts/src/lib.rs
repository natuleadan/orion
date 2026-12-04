//! Core zero-dependency domain contracts for Orion.

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod audit;
pub mod context;
pub mod decimal;
pub mod error;
pub mod limits;
#[cfg(any(target_has_atomic = "64", feature = "std"))]
pub mod metrics;
#[cfg(any(target_has_atomic = "64", feature = "std"))]
pub mod observe;
pub mod patch;
pub mod ports;
pub mod protocol;
pub mod schema;
pub mod types;
pub mod validation;

#[cfg(any(test, feature = "test-util"))]
pub mod test_util;

pub use audit::{SecurityAuditEvent, SecurityAuditKind};
pub use context::{Clock, CorrelationId, EntropySource, MonotonicClockPort, ProjectionRole, ReadConsistency, TenantScope};
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub use context::{CallContext, CancellationToken};
#[cfg(any(target_has_atomic = "64", feature = "std"))]
pub use context::PortableAtomicU64;
pub use error::{DomainError, ErrorKind, ErrorText, DomainErrorExt};
pub use limits::{ByteQuota, MaxBytes, Offset64, PageRequest};
#[cfg(any(target_has_atomic = "64", feature = "std"))]
pub use metrics::{
    HTTP_ENDPOINT_STATUS_TOTAL, HTTP_ERRORS_TOTAL, AccessLogMode, HttpErrorCounter, RedMetrics,
    RedSnapshot, StatusClass, http_errors_total, record_http_error, record_red, red_snapshot,
};
#[cfg(any(target_has_atomic = "64", feature = "std"))]
pub use observe::{
    RED_SHARDS, UNMATCHED_TOTAL, SampleRate, ShardedRedMetrics, SingleHandleGuard, TraceContext,
    UnmatchedCounter,
};
pub use patch::Patch;
#[cfg(feature = "alloc")]
pub use ports::BoxFuture;
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub use ports::{
    AssetStore, AsyncTimerPort, CacheStore, DistributedLockPort, ErrorTranslator, HealthProbe,
    IdempotencyStore, JobQueuePort, OperationCall, OperationInvoker, OperationOutput,
    OutboundGrpcPort, OutboundHttpPort, OutboundSsePort, OutboundWssPort, PubSubPort,
    RateLimitStore, TaskSpawnerPort, UnitOfWork,
};
pub use ports::{Decoder, Encoder, PoolHealth, PoolHealthState, RecordDecode, RecordEncode, SyncRunner};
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
