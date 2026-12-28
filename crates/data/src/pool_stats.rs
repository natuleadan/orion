//! Lifecycle configuration and observability counters for session/resource pools (`no_std`).

/// Expiration and warm-standby lifecycle thresholds for pooled resources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PoolLifecycleConfig {
    /// Minimum idle entries preserved against `idle_ttl_ms` (never overrides `max_lifetime_ms`).
    pub min_idle: usize,
    /// Optional idle timeout in milliseconds after return (`None` = no idle expiration).
    pub idle_ttl_ms: Option<u64>,
    /// Optional maximum total lifetime in milliseconds since creation (`None` = unlimited).
    pub max_lifetime_ms: Option<u64>,
}

/// Cumulative resource pool statistics snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PoolStats {
    /// Currently idle resources.
    pub idle: usize,
    /// Currently checked-out resources.
    pub in_use: usize,
    /// Maximum configured pool capacity.
    pub max_sessions: usize,
    /// Checkouts fulfilled from an already-open idle resource.
    pub hits: u64,
    /// Acquires that created a fresh resource.
    pub misses: u64,
    /// Idle resources evicted due to `idle_ttl_ms`.
    pub idle_evictions: u64,
    /// Resources evicted due to `max_lifetime_ms`.
    pub lifetime_evictions: u64,
    /// Resources explicitly discarded by callers.
    pub discarded: u64,
    /// Acquire attempts rejected because the pool or key cap was full.
    pub full_rejections: u64,
}
