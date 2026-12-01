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
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DiCycleDetected => f.write_str("cycle detected in module or provider graph"),
            Self::SingletonRequestCapture => f.write_str("singleton cannot capture request-scoped provider"),
            Self::ProviderNotFound => f.write_str("provider not registered"),
            Self::PluginFatal => f.write_str("fatal plugin initialization failure"),
            Self::InvalidCronExpr => f.write_str("invalid cron expression"),
            Self::QueueFull => f.write_str("bounded runtime queue is full"),
            Self::ShutdownTriggered => f.write_str("runtime shutdown already triggered"),
            Self::InvalidStage => f.write_str("pipeline stage not found"),
            Self::InvalidPipelineStatus => f.write_str("invalid pipeline status"),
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
        };
        Self::new(kind, code, msg)
    }
}
