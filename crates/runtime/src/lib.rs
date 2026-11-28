//! Core runtime lifecycle, 15 hooks, DI scopes, plugins, bounded channels, and cron scheduling.

pub mod channels;
pub mod error;
pub mod hooks;
pub mod lifecycle;
pub mod services;

pub use channels::{CronExpr, LatestValueChannel, SeqReconciler, TwoLaneQueue, fuzz_parse_cron};
pub use error::RuntimeError;
pub use hooks::{ALL_HOOKS, HookRegistry, ExtensionDescriptor, STARTUP_HOOKS, SHUTDOWN_HOOKS};
pub use lifecycle::{
    LifecycleHook, ModuleCondition, ModuleGraph, OrionPlugin, PipelineStage, ExtensionFault, Scope,
    ProviderCatalog,
};
pub use services::{
    TopicBus, InMemoryCacheStore, JobLane, JobQueue, JobRecord, JobStatus, Scheduler, TieredCache,
};
