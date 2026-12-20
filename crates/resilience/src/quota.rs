//! Dynamic bandwidth quotas, O(1) stream memory budgets, rate limiting, idempotency, and reconnect.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::error::ResilienceError;

#[path = "quota_aligned.rs"]
mod aligned;
#[path = "quota_sliding.rs"]
mod sliding;
#[path = "reconnect.rs"]
mod reconnect;

pub use aligned::AlignedPeriodLimiter;
pub use reconnect::ReconnectStateMachine;
pub use sliding::SlidingWindowLimiter;

/// Dynamic per-second bandwidth quota (`u64` bytes/sec) preventing egress/ingress saturation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BandwidthQuota {
    bytes_per_sec: u64,
    window_start_ms: u64,
    used_in_window: u64,
}

impl BandwidthQuota {
 /// Creates a [`BandwidthQuota`] with an initial dynamic cap in bytes/sec.
    pub const fn new(bytes_per_sec: u64) -> Self { Self { bytes_per_sec, window_start_ms: 0, used_in_window: 0 } }

 /// Dynamically updates the throughput limit (e.g. from `100 KiB/s` to `1 GiB/s`).
    pub const fn set_bytes_per_sec(&mut self, bytes_per_sec: u64) {
        self.bytes_per_sec = bytes_per_sec;
    }

 /// Consumes `bytes` at `now_ms`, rejecting if the current 1s window would overflow.
 ///
 /// # Errors
 ///
 /// Returns [`ResilienceError::BandwidthExceeded`] if `bytes` exceeds the remaining quota.
    pub const fn try_consume(&mut self, bytes: u64, now_ms: u64) -> Result<(), ResilienceError> {
        if now_ms.saturating_sub(self.window_start_ms) >= 1_000 {
            self.window_start_ms = now_ms;
            self.used_in_window = 0;
        }
        let Some(next) = self.used_in_window.checked_add(bytes) else {
            return Err(ResilienceError::BandwidthExceeded);
        };
        if next > self.bytes_per_sec {
            return Err(ResilienceError::BandwidthExceeded);
        }
        self.used_in_window = next;
        Ok(())
    }
}

/// One gibibyte per second, the ceiling for authorized high-throughput links.
pub const GIB_PER_SEC: u64 = 1_u64 << 30;

/// Unlimited bandwidth marker for explicitly authorized paths (no cap enforced by itself).
pub const UNLIMITED_BANDWIDTH: u64 = u64::MAX;

/// Reloadable dynamic value: the consumer swaps the budget without rebuilding the owner.
pub trait Reloadable<T> {
    /// Replaces the live value with `value`.
    fn reload(&mut self, value: T);
}

impl Reloadable<u64> for BandwidthQuota {
    /// Reloads the per-second cap (same as [`BandwidthQuota::set_bytes_per_sec`]).
    fn reload(&mut self, bytes_per_sec: u64) {
        self.set_bytes_per_sec(bytes_per_sec);
    }
}

/// Per-scope bandwidth quotas sharing one default with named overrides.
///
/// Scopes are plain strings (`tenant:acme`, `role:api`, `route:/upload`); the
/// default applies when a scope has no explicit entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedBandwidthQuota {
    default: BandwidthQuota,
    scopes: BTreeMap<String, BandwidthQuota>,
}

impl ScopedBandwidthQuota {
    /// Creates a scoped quota set with `default` for unlisted scopes.
    #[must_use]
    pub fn new(default: BandwidthQuota) -> Self {
        Self {
            default,
            scopes: BTreeMap::new(),
        }
    }

    /// Assigns an explicit quota to `scope`.
    pub fn set_scope(&mut self, scope: &str, quota: BandwidthQuota) {
        self.scopes.insert(String::from(scope), quota);
    }

    /// Consumes `bytes` from the scope (or default) quota at `now_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`ResilienceError::BandwidthExceeded`] if the window quota would overflow.
    pub fn try_consume(&mut self, scope: &str, bytes: u64, now_ms: u64) -> Result<(), ResilienceError> {
        if let Some(quota) = self.scopes.get_mut(scope) {
            return quota.try_consume(bytes, now_ms);
        }
        self.default.try_consume(bytes, now_ms)
    }
}

/// O(1) streaming RAM budget enforcing bounded in-flight buffering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamMemoryBudget {
    max_bytes: u64,
    in_use: u64,
}

impl StreamMemoryBudget {
 /// Creates a [`StreamMemoryBudget`] with a strict `max_bytes` ceiling.
    pub const fn new(max_bytes: u64) -> Self { Self { max_bytes, in_use: 0 } }

 /// Reserves `bytes` from the stream RAM budget.
 ///
 /// # Errors
 ///
 /// Returns [`ResilienceError::MemoryBudgetExceeded`] if `in_use + bytes > max_bytes`.
    pub const fn try_reserve(&mut self, bytes: u64) -> Result<(), ResilienceError> {
        let Some(next) = self.in_use.checked_add(bytes) else {
            return Err(ResilienceError::MemoryBudgetExceeded);
        };
        if next > self.max_bytes {
            return Err(ResilienceError::MemoryBudgetExceeded);
        }
        self.in_use = next;
        Ok(())
    }

 /// Releases `bytes` back to the budget.
    pub const fn release(&mut self, bytes: u64) {
        self.in_use = self.in_use.saturating_sub(bytes);
    }

 /// Returns currently reserved bytes.
    pub const fn in_use(self) -> u64 {
        self.in_use
    }
}

/// Reaction of a stream consumer when its memory budget is exhausted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "closed backpressure policy")]
pub enum StreamBackpressure {
    /// Reject the new reservation without changing the budget (`Pause`).
    Defer,
    /// Free an equivalent older reservation before retrying (`DropOldest`).
    ReleaseOldest,
}

impl StreamBackpressure {
    /// Applies this policy to `budget` for `bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`ResilienceError::MemoryBudgetExceeded`] when the reservation
    /// cannot be satisfied even after the configured release.
    pub fn apply(self, budget: &mut StreamMemoryBudget, bytes: u64) -> Result<(), ResilienceError> {
        if matches!(self, Self::ReleaseOldest) {
            budget.release(bytes);
        }
        budget.try_reserve(bytes)
    }
}

/// Dynamic cap function evaluated against a limiter key.
#[derive(Debug, Clone, Copy)]
pub struct QuotaCeilingResolver(fn(&str) -> u32);
impl QuotaCeilingResolver {
    /// Wraps `evaluate` as a reloadable dynamic cap.
    pub const fn new(evaluate: fn(&str) -> u32) -> Self { Self(evaluate) }
    /// Evaluates the cap for `key`.
    pub fn evaluate(self, key: &str) -> u32 { (self.0)(key) }
}
/// Ordered role rules; the first role matching a key wins.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PerRoleLimits(Vec<(String, u32)>);
impl PerRoleLimits {
    /// Creates an empty rule set.
    #[must_use]
    pub fn new() -> Self { Self::default() }
    /// Appends a rule; earlier rules take precedence.
    #[must_use]
    pub fn with_role(mut self, role: &str, limit: u32) -> Self { self.0.push((String::from(role), limit)); self }
    /// Returns the first rule whose role equals or prefixes `key`.
    #[must_use]
    pub fn limit_for(&self, key: &str) -> Option<u32> {
        self.0.iter().find(|(role, _)| key == role || key.starts_with(role.as_str())).map(|(_, limit)| *limit)
    }
}

/// Fixed-window in-memory rate limiter.
#[derive(Debug, Clone)]
pub struct RateLimiter {
    limit: u32,
    window_ms: u64,
    buckets: BTreeMap<String, (u64, u32)>,
    ceiling_resolver: Option<QuotaCeilingResolver>,
    role_limits: Option<PerRoleLimits>,
}

impl RateLimiter {
 /// Creates a [`RateLimiter`] allowing `limit` requests per `window_ms`.
    pub const fn new(limit: u32, window_ms: u64) -> Self {
        Self {
            limit,
            window_ms,
            buckets: BTreeMap::new(),
            ceiling_resolver: None,
            role_limits: None,
        }
    }

    /// Returns the per-window permit limit.
    #[must_use] pub const fn limit(&self) -> u32 { self.limit }
    /// Updates the per-window permit limit in place (clamped to at least 1).
    pub fn set_limit(&mut self, limit: u32) { self.limit = limit.max(1); }
    /// Returns the window length in milliseconds.
    #[must_use] pub const fn window_ms(&self) -> u64 { self.window_ms }
    /// Attaches a dynamic cap evaluated per bucket key.
    #[must_use]
    pub fn with_ceiling_resolver(mut self, ceiling_resolver: QuotaCeilingResolver) -> Self { self.ceiling_resolver = Some(ceiling_resolver); self }
    /// Attaches ordered role rules; first match wins.
    #[must_use]
    pub fn with_role_limits(mut self, limits: PerRoleLimits) -> Self { self.role_limits = Some(limits); self }

    /// Returns the effective permit limit for `key` (role rule, dynamic cap, or base limit).
    #[must_use]
    pub fn effective_limit(&self, key: &str) -> u32 {
        self.role_limits.as_ref().and_then(|rules| rules.limit_for(key))
            .or_else(|| self.ceiling_resolver.map(|cap| cap.evaluate(key))).unwrap_or(self.limit)
    }

    /// Returns remaining post-auth permits for `key` under its effective limit.
    #[must_use]
    pub fn remaining_post_auth(&self, key: &str, now_ms: u64) -> u32 {
        let limit = self.effective_limit(key);
        match self.buckets.get(key) {
            Some((start, used)) if now_ms.saturating_sub(*start) < self.window_ms => limit.saturating_sub(*used),
            _ => limit,
        }
    }

    /// Consumes one post-auth permit under the first matching role or dynamic cap.
    ///
    /// # Errors
    ///
    /// Returns [`ResilienceError::RateLimited`] when the effective cap is exhausted.
    pub fn check_post_auth(&mut self, key: &str, now_ms: u64) -> Result<u32, ResilienceError> {
        self.sweep_expired(now_ms);
        let limit = self.effective_limit(key);
        let entry = match self.buckets.get_mut(key) {
            Some(entry) => entry,
            None => self.buckets.entry(String::from(key)).or_insert((now_ms, 0)),
        };
        if now_ms.saturating_sub(entry.0) >= self.window_ms { *entry = (now_ms, 0); }
        if entry.1 >= limit { return Err(ResilienceError::RateLimited); }
        entry.1 += 1;
        Ok(limit - entry.1)
    }

 /// Checks and consumes one permit for `key` at `now_ms`.
 ///
 /// # Errors
 ///
 /// Returns [`ResilienceError::RateLimited`] when the window quota is exhausted.
    pub fn check_and_consume(&mut self, key: &str, now_ms: u64) -> Result<u32, ResilienceError> {
        self.sweep_expired(now_ms);
        let limit = self.effective_limit(key);
        let entry = match self.buckets.get_mut(key) {
            Some(entry) => entry,
            None => self.buckets.entry(String::from(key)).or_insert((now_ms, 0)),
        };
        if now_ms.saturating_sub(entry.0) >= self.window_ms {
            *entry = (now_ms, 0);
        }
        if entry.1 >= limit {
            return Err(ResilienceError::RateLimited);
        }
        entry.1 += 1;
        Ok(limit - entry.1)
    }

    /// Lazily drops expired buckets once the map grows past 4096 keys, so
    /// rotating keys cannot grow state without bound. Runs at most on
    /// accesses past the threshold, never per request below it.
    fn sweep_expired(&mut self, now_ms: u64) {
        if self.buckets.len() > 4096 {
            let window_ms = self.window_ms;
            self.buckets
                .retain(|_, (start, _)| start.saturating_add(window_ms) > now_ms);
        }
    }

    /// Returns the window start of the live bucket for `key`, if any.
    #[must_use]
    pub fn current_window_start(&self, key: &str) -> Option<u64> {
        self.buckets.get(key).map(|(start, _)| *start)
    }

    /// Releases one permit only when `key`'s live bucket is still the
    /// admitted window (a late refund never eats a later window).
    pub fn release_in_window(&mut self, key: &str, window_start: u64) {
        if let Some(entry) = self.buckets.get_mut(key)
            && entry.0 == window_start
        {
            entry.1 = entry.1.saturating_sub(1);
        }
    }

    /// Returns how many keys currently carry bucket state.
    #[must_use]
    pub fn tracked(&self) -> usize {
        self.buckets.len()
    }

    /// Returns remaining permits for `key` at `now_ms` without consuming.
    #[must_use]
    pub fn remaining(&self, key: &str, now_ms: u64) -> u32 {
        let limit = self.effective_limit(key);
        match self.buckets.get(key) {
            Some((start, used)) if now_ms.saturating_sub(*start) < self.window_ms => {
                limit.saturating_sub(*used)
            }
            _ => limit,
        }
    }

    /// Returns milliseconds until `key`'s window resets at `now_ms` (0 when fresh).
    #[must_use]
    pub fn window_resets_in_ms(&self, key: &str, now_ms: u64) -> u64 {
        match self.buckets.get(key) {
            Some((start, _)) => start.saturating_add(self.window_ms).saturating_sub(now_ms),
            None => 0,
        }
    }

    /// Releases one consumed permit for `key` (skip failed requests on errors).
    pub fn release(&mut self, key: &str) { if let Some(entry) = self.buckets.get_mut(key) { entry.1 = entry.1.saturating_sub(1); } }

    /// Drops the whole bucket for `key` (cancel on persistent failures).
    pub fn reset(&mut self, key: &str) { let _ = self.buckets.remove(key); }
}

/// Dimension naming for keyed rate limiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RateLimitDimension {
    /// Single global bucket.
    Global,
    /// Per client IP address.
    Ip,
    /// Per authenticated identity.
    Identity,
    /// Per API key.
    ApiKey,
    /// Per role.
    Role,
    /// Per tenant.
    Tenant,
    /// Per operation endpoint.
    Endpoint,
}

impl RateLimitDimension {
    /// Builds the canonical bucket key for `dimension` and `value`.
    #[must_use]
    pub fn scoped_key(&self, value: &str) -> String {
        match self {
            Self::Global => String::from("global"),
            Self::Ip => alloc::format!("ip:{value}"),
            Self::Identity => alloc::format!("identity:{value}"),
            Self::ApiKey => alloc::format!("apikey:{value}"),
            Self::Role => alloc::format!("role:{value}"),
            Self::Tenant => alloc::format!("tenant:{value}"),
            Self::Endpoint => alloc::format!("endpoint:{value}"),
        }
    }
}

/// Canonical brute-force bucket key: endpoint without query or fragment,
/// length-prefixed so endpoint/actor boundaries cannot collide.
fn brute_key(endpoint: &str, actor: &str) -> String {
    let ep = endpoint.split(['?', '#']).next().unwrap_or(endpoint);
    alloc::format!("{}:{}|{}:{}", ep.len(), ep, actor.len(), actor)
}

/// Progressive brute-force protector keyed by `(endpoint, actor)`.
#[derive(Debug, Clone)]
pub struct BruteForceProtector {
    max_failures: u32,
    base_lock_ms: u64,
    entries: BTreeMap<String, (u32, u64)>,
}

impl BruteForceProtector {
 /// Creates a [`BruteForceProtector`].
    pub const fn new(max_failures: u32, base_lock_ms: u64) -> Self {
        Self {
            max_failures,
            base_lock_ms,
            entries: BTreeMap::new(),
        }
    }

 /// Checks whether `(endpoint, actor)` is currently locked out at `now_ms`.
 ///
 /// # Errors
 ///
 /// Returns [`ResilienceError::BruteForceLocked`] while locked.
    pub fn check(&self, endpoint: &str, actor: &str, now_ms: u64) -> Result<(), ResilienceError> {
        let key = brute_key(endpoint, actor);
        if let Some(&(_, until_ms)) = self.entries.get(&key)
            && now_ms < until_ms
        {
            return Err(ResilienceError::BruteForceLocked);
        }
        Ok(())
    }

 /// Records a failed authentication attempt.
    pub fn record_failure(&mut self, endpoint: &str, actor: &str, now_ms: u64) {
        let key = brute_key(endpoint, actor);
        let entry = self.entries.entry(key).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
        if entry.0 >= self.max_failures {
            let exp = entry.0.saturating_sub(self.max_failures).min(6);
            let lock = self.base_lock_ms.saturating_mul(1_u64 << exp);
            entry.1 = now_ms.saturating_add(lock);
        }
    }

 /// Clears failure history upon successful authentication.
    pub fn record_success(&mut self, endpoint: &str, actor: &str) {
        let key = brute_key(endpoint, actor);
        self.entries.remove(&key);
    }
}

#[cfg(test)]
mod tests {
    use super::{QuotaCeilingResolver, PerRoleLimits, RateLimiter};
    #[test]
    fn first_match_and_dynamic_cap_are_observable() {
        let rules = PerRoleLimits::new()
            .with_role("identity:svc-", 3)
            .with_role("identity:", 1);
        let mut limiter = RateLimiter::new(2, 1_000)
            .with_role_limits(rules)
            .with_ceiling_resolver(QuotaCeilingResolver::new(|key| if key == "apikey:vip" { 9 } else { 1 }));
        assert_eq!(limiter.check_post_auth("identity:svc-a", 0), Ok(2));
        assert_eq!(limiter.check_post_auth("identity:svc-a", 0), Ok(1));
        assert_eq!(limiter.check_post_auth("identity:svc-a", 0), Ok(0));
        assert!(limiter.check_post_auth("identity:svc-a", 0).is_err());
        assert_eq!(limiter.check_post_auth("identity:user", 0), Ok(0));
        assert_eq!(limiter.check_post_auth("apikey:vip", 0), Ok(8));
        assert_eq!(limiter.check_post_auth("apikey:vip", 0), Ok(7));
    }

    #[test]
    fn release_in_window_ignores_stale_windows() {
        let mut limiter = RateLimiter::new(1, 100);
        assert_eq!(limiter.check_and_consume("k", 0), Ok(0));
        let first_window = limiter.current_window_start("k").expect("window");
        // Window rolls over on next consume at t=150.
        assert_eq!(limiter.check_and_consume("k", 150), Ok(0));
        assert_eq!(limiter.check_and_consume("k", 150), Err(crate::error::ResilienceError::RateLimited));
        // Late refund for the first window must not eat the new window.
        limiter.release_in_window("k", first_window);
        assert_eq!(limiter.remaining("k", 150), 0, "new window still exhausted");
        // Refund of the live window frees exactly one permit.
        let live = limiter.current_window_start("k").expect("live window");
        limiter.release_in_window("k", live);
        assert_eq!(limiter.remaining("k", 150), 1);
    }

    #[test]
    fn expired_buckets_are_swept_above_the_threshold() {
        let mut limiter = RateLimiter::new(10, 100);
        for i in 0..5_000 {
            let _ = limiter.check_and_consume(&alloc::format!("k{i}"), 0);
        }
        assert!(limiter.tracked() > 4096);
        // One access past the threshold at a later time sweeps expired buckets.
        let _ = limiter.check_and_consume("fresh", 200);
        assert!(limiter.tracked() < 100, "expired buckets swept, tracked={}", limiter.tracked());
    }
}
