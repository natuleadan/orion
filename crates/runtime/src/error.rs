//! Error taxonomy for `orion-runtime`.

use core::fmt;

use orion_contracts::{DomainError, ErrorKind};

/// Runtime lifecycle, DI container, channel, and scheduler errors.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RuntimeError {
 /// Dependency injection or module graph contains a cycle.
    DiCycleDetected,
 /// `Singleton` attempted to capture a `RequestScope` provider.
    SingletonRequestCapture,
 /// Requested provider is not registered in the container.
    ProviderNotFound,
 /// Fatal plugin failure aborting startup.
    PluginFatal,
    /// Duplicate plugin name detected during boot validation.
    PluginDuplicate,
    /// Scheduler was explicitly aborted.
    Aborted,
 /// Invalid cron expression or impossible calendar date.
    InvalidCronExpr,
 /// Bounded queue capacity reached.
    QueueFull,
 /// Runtime shutdown already triggered.
    ShutdownTriggered,
 /// Requested pipeline stage does not exist in the chain.
    InvalidStage,
 /// Short-circuit status outside the valid HTTP response range.
    InvalidPipelineStatus,
    /// Exact chain of a port missing during isolated module boot.
    MissingPortChain(String),
    /// Exact chain of a port provided by more than one module.
    DuplicatePortChain(String),
    /// Exact singleton-to-request-scope capture chain.
    SingletonCaptureTrace(String),
    /// Exact dependency cycle chain from boot-order analysis.
    DiCycleTrace(String),
    /// Provider type is already registered in the container.
    ProviderAlreadyRegistered,
    /// Runtime synchronization lock was poisoned.
    LockPoisoned,
    /// Filesystem or sink I/O operation failed.
    IoError,
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DiCycleDetected => f.write_str("cycle detected in module or provider graph"),
            Self::SingletonRequestCapture => f.write_str("singleton cannot capture request-scoped provider"),
            Self::ProviderNotFound => f.write_str("provider not registered"),
            Self::PluginFatal => f.write_str("fatal plugin initialization failure"),
            Self::PluginDuplicate => f.write_str("duplicate plugin name"),
            Self::Aborted => f.write_str("scheduler aborted"),
            Self::InvalidCronExpr => f.write_str("invalid cron expression"),
            Self::QueueFull => f.write_str("bounded runtime queue is full"),
            Self::ShutdownTriggered => f.write_str("runtime shutdown already triggered"),
            Self::InvalidStage => f.write_str("pipeline stage not found"),
            Self::InvalidPipelineStatus => f.write_str("invalid pipeline status"),
            Self::MissingPortChain(chain) => write!(f, "missing port chain: {chain}"),
            Self::DuplicatePortChain(chain) => write!(f, "duplicate port chain: {chain}"),
            Self::SingletonCaptureTrace(chain) => {
                write!(f, "singleton request-scope capture: {chain}")
            }
            Self::DiCycleTrace(chain) => write!(f, "dependency cycle: {chain}"),
            Self::ProviderAlreadyRegistered => f.write_str("provider already registered"),
            Self::LockPoisoned => f.write_str("runtime synchronization lock poisoned"),
            Self::IoError => f.write_str("runtime I/O error"),
        }
    }
}

impl std::error::Error for RuntimeError {}

impl From<RuntimeError> for DomainError {
    fn from(err: RuntimeError) -> Self {
        let (kind, code, msg) = match err {
            RuntimeError::DiCycleDetected => {
                (ErrorKind::Internal, "RT_DI_CYCLE", "cycle detected in module graph")
            }
            RuntimeError::SingletonRequestCapture => {
                (ErrorKind::Internal, "RT_SCOPE_VIOLATION", "singleton captured request scope")
            }
            RuntimeError::ProviderNotFound => {
                (ErrorKind::NotFound, "RT_PROVIDER_MISSING", "provider not registered")
            }
            RuntimeError::PluginFatal => {
                (ErrorKind::Internal, "RT_PLUGIN_FATAL", "fatal plugin initialization error")
            }
            RuntimeError::PluginDuplicate => {
                (ErrorKind::Conflict, "RT_PLUGIN_DUPLICATE", "duplicate plugin name")
            }
            RuntimeError::Aborted => {
                (ErrorKind::Unavailable, "RT_ABORTED", "scheduler aborted")
            }
            RuntimeError::InvalidCronExpr => {
                (ErrorKind::InvalidInput, "RT_INVALID_CRON", "invalid cron expression")
            }
            RuntimeError::QueueFull => {
                (ErrorKind::Unavailable, "RT_QUEUE_FULL", "bounded queue full")
            }
            RuntimeError::ShutdownTriggered => {
                (ErrorKind::Unavailable, "RT_SHUTDOWN", "runtime shutdown triggered")
            }
            RuntimeError::InvalidStage => {
                (ErrorKind::InvalidInput, "RT_INVALID_STAGE", "pipeline stage not found")
            }
            RuntimeError::InvalidPipelineStatus => {
                (ErrorKind::InvalidInput, "PIPELINE_INVALID_STATUS", "invalid pipeline status")
            }
            RuntimeError::MissingPortChain(_) => {
                (ErrorKind::NotFound, "RT_MISSING_PORT", "missing port chain")
            }
            RuntimeError::DuplicatePortChain(_) => {
                (ErrorKind::Conflict, "RT_DUPLICATE_PORT", "duplicate port chain")
            }
            RuntimeError::SingletonCaptureTrace(_) => {
                (ErrorKind::Internal, "RT_SCOPE_TRACE", "singleton captured request scope")
            }
            RuntimeError::DiCycleTrace(_) => {
                (ErrorKind::Internal, "RT_DI_CYCLE_TRACE", "dependency cycle detected")
            }
            RuntimeError::ProviderAlreadyRegistered => {
                (ErrorKind::Conflict, "RT_DUPLICATE_PROVIDER", "provider already registered")
            }
            RuntimeError::LockPoisoned => {
                (ErrorKind::Internal, "RT_LOCK_POISONED", "runtime lock poisoned")
            }
            RuntimeError::IoError => {
                (ErrorKind::Internal, "RT_IO_ERROR", "runtime I/O error")
            }
        };
        Self::new(kind, code, msg)
    }
}
