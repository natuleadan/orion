//! Shared serving state: one guard set per listener, many pipelines.
//!
//! A [`Pipeline`](crate::pipeline::Pipeline) built per request loses every
//! policy counter on the next request (rate-limit buckets, breaker state,
//! idempotency leases, brute-force tallies). [`SharedGuards`] holds one set of
//! guards per listener; each per-request pipeline borrows them through
//! [`Shared`], so limits hold across connections while dispatch stays parallel.
//!
//! ```rust
//! use orion_facade::shared::{Shared, SharedGuards};
//! use orion_resilience::RateLimiter;
//!
//! let bundle = SharedGuards::new()
//!     .with_pre_rate_limiter(RateLimiter::new(4, 60_000));
//! let mut client = bundle.pre_rate_limiter().expect("configured");
//! # let mut guard = client.lock();
//! # let _ = guard;
//! ```

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use orion_resilience::{
    BruteForceProtector, Bulkhead, TripGate, GcraLimiter, IdempotencyGuard, RateLimiter,
    SlidingWindowLimiter, TokenBucketLimiter,
};

/// Consumer rate-limit key resolver: maps a call to a custom bucket key.
pub type RateKeyResolver =
    Arc<dyn Fn(&orion_contracts::CallContext, &BTreeMap<String, String>) -> Option<String> + Send + Sync>;

/// Consumer rate-limit key resolver receiving `(ctx, headers, path)`.
pub type RateKeyPathResolver =
    Arc<dyn Fn(&orion_contracts::CallContext, &BTreeMap<String, String>, &str) -> Option<String> + Send + Sync>;

/// Policy state owned privately or borrowed from a shared listener bundle.
#[derive(Debug)]
#[expect(clippy::exhaustive_enums, reason = "owned-or-shared is the complete sharing ontology")]
pub enum Shared<T> {
    /// Per-pipeline state, dropped with its pipeline.
    Owned(T),
    /// Listener-wide state shared across pipelines through a mutex.
    Shared(Arc<Mutex<T>>),
}

impl<T> Shared<T> {
    /// Locks shared state or borrows owned state for one guarded section.
    ///
    /// Keep the returned guard scoped to synchronous sections only; holding it
    /// across `.await` would block every pipeline sharing the guard.
    ///
    /// # Panics
    ///
    /// Panics if a shared mutex is poisoned by a panicking holder.
    #[must_use]
    pub fn lock(&mut self) -> SharedGuard<'_, T> {
        match self {
            Self::Owned(value) => SharedGuard::Owned(value),
            Self::Shared(slot) => SharedGuard::Locked(
                slot.lock()
                    .expect("shared policy guard lock poisoned"),
            ),
        }
    }
}

/// One guarded section over owned or shared policy state.
#[derive(Debug)]
#[expect(clippy::exhaustive_enums, reason = "owned-or-locked is the complete guard ontology")]
pub enum SharedGuard<'a, T> {
    /// Borrow of per-pipeline state.
    Owned(&'a mut T),
    /// Locked listener-wide state.
    Locked(MutexGuard<'a, T>),
}

impl<T> std::ops::Deref for SharedGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Owned(value) => value,
            Self::Locked(guard) => guard,
        }
    }
}

impl<T> std::ops::DerefMut for SharedGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Owned(value) => value,
            Self::Locked(guard) => guard,
        }
    }
}

/// Reference to an external key-value store shared across replicas.
///
/// The facade never opens a network connection; consumers map this reference
/// to their own store when wiring the bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvRef {
    name: String,
}

impl KvRef {
    /// Binds a reference by its consumer-defined name.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self { name: name.into() }
    }

    /// Returns the consumer-defined reference name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// Notice emitted when policy guards fall back to replica-local state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DegradeNotice {
    /// No external KV reference is bound, so counters stay local per replica.
    LocalOnly,
}

impl core::fmt::Display for DegradeNotice {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::LocalOnly => formatter.write_str(
                "external kv reference missing; policy counters are local to this replica",
            ),
        }
    }
}

/// Listener-wide policy guards shared by every per-request pipeline.
///
/// All fields start empty (`None` = keep the pipeline's own guard), so a
/// default bundle changes nothing; only configured entries override.
#[derive(Default, Clone)]
pub struct SharedGuards {
    pre_rate: Option<Arc<Mutex<RateLimiter>>>,
    pre_gcra: Option<Arc<Mutex<GcraLimiter>>>,
    post_rate: Option<Arc<Mutex<RateLimiter>>>,
    token_bucket: Option<Arc<Mutex<TokenBucketLimiter>>>,
    window_limiter: Option<Arc<Mutex<SlidingWindowLimiter>>>,
    idempotency: Option<Arc<Mutex<IdempotencyGuard>>>,
    breaker: Option<Arc<Mutex<TripGate>>>,
    route_breakers: BTreeMap<String, Arc<Mutex<TripGate>>>,
    bulkhead: Option<Arc<Mutex<Bulkhead>>>,
    bruteforce: Option<Arc<Mutex<BruteForceProtector>>>,
    kv_ref: Option<KvRef>,
    rate_key_resolver: Option<RateKeyResolver>,
    rate_key_path_resolver: Option<RateKeyPathResolver>,
}

impl core::fmt::Debug for SharedGuards {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SharedGuards")
            .field("pre_rate", &self.pre_rate.is_some())
            .field("pre_gcra", &self.pre_gcra.is_some())
            .field("post_rate", &self.post_rate.is_some())
            .field("token_bucket", &self.token_bucket.is_some())
            .field("window_limiter", &self.window_limiter.is_some())
            .field("idempotency", &self.idempotency.is_some())
            .field("breaker", &self.breaker.is_some())
            .field("route_breakers", &self.route_breakers.len())
            .field("bulkhead", &self.bulkhead.is_some())
            .field("bruteforce", &self.bruteforce.is_some())
            .field("kv_ref", &self.kv_ref.is_some())
            .field("rate_key_resolver", &self.rate_key_resolver.is_some())
            .field("rate_key_path_resolver", &self.rate_key_path_resolver.is_some())
            .finish()
    }
}

impl SharedGuards {
    /// Creates an empty bundle that overrides nothing.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    /// Shares one pre-authentication quota across pipelines.
    #[must_use]
    pub fn with_pre_rate_limiter(mut self, limiter: RateLimiter) -> Self {
        self.pre_rate = Some(Arc::new(Mutex::new(limiter)));
        self
    }
    /// Shares one GCRA pre-authentication quota across pipelines.
    #[must_use]
    pub fn with_pre_gcra_limiter(mut self, limiter: GcraLimiter) -> Self {
        self.pre_gcra = Some(Arc::new(Mutex::new(limiter)));
        self
    }
    /// Shares one post-authentication quota across pipelines.
    #[must_use]
    pub fn with_post_rate_limiter(mut self, limiter: RateLimiter) -> Self {
        self.post_rate = Some(Arc::new(Mutex::new(limiter)));
        self
    }
    /// Shares one token-bucket quota across pipelines.
    #[must_use]
    pub fn with_token_bucket_limiter(mut self, limiter: TokenBucketLimiter) -> Self {
        self.token_bucket = Some(Arc::new(Mutex::new(limiter)));
        self
    }
    /// Shares one sliding-window quota across pipelines.
    #[must_use]
    pub fn with_sliding_window_limiter(mut self, limiter: SlidingWindowLimiter) -> Self {
        self.window_limiter = Some(Arc::new(Mutex::new(limiter)));
        self
    }
    /// Shares one idempotency guard across pipelines.
    #[must_use]
    pub fn with_idempotency(mut self, guard: IdempotencyGuard) -> Self {
        self.idempotency = Some(Arc::new(Mutex::new(guard)));
        self
    }
    /// Shares one route-keyed circuit breaker across pipelines.
    #[must_use]
    pub fn with_route_breaker(mut self, template: impl Into<String>, breaker: TripGate) -> Self {
        self.route_breakers.insert(template.into(), Arc::new(Mutex::new(breaker)));
        self
    }
    /// Returns the shared route breakers keyed by template, cloned for wiring.
    pub(crate) fn route_breakers(&self) -> BTreeMap<String, Arc<Mutex<TripGate>>> {
        self.route_breakers.clone()
    }
    /// Shares one circuit breaker across pipelines.
    #[must_use]
    pub fn with_breaker(mut self, breaker: TripGate) -> Self {
        self.breaker = Some(Arc::new(Mutex::new(breaker)));
        self
    }
    /// Shares one concurrency bulkhead across pipelines.
    #[must_use]
    pub fn with_bulkhead(mut self, bulkhead: Bulkhead) -> Self {
        self.bulkhead = Some(Arc::new(Mutex::new(bulkhead)));
        self
    }
    /// Shares one brute-force protector across pipelines.
    #[must_use]
    pub fn with_brute_force(mut self, protector: BruteForceProtector) -> Self {
        self.bruteforce = Some(Arc::new(Mutex::new(protector)));
        self
    }
    /// Binds an external KV reference shared by all guards in this bundle.
    #[must_use]
    pub fn with_kv_ref(mut self, kv: KvRef) -> Self {
        self.kv_ref = Some(kv);
        self
    }

    /// Installs a consumer rate-limit key resolver for every pipeline using this bundle.
    ///
    /// When the resolver returns a non-empty key for a call, pre-auth
    /// and post-auth quotas bucket by that key instead of the
    /// dimension-derived one; returning `None` keeps the fallback.
    #[must_use]
    pub fn with_rate_key_resolver(
        mut self,
        resolver: impl Fn(&orion_contracts::CallContext, &BTreeMap<String, String>) -> Option<String>
            + Send
            + Sync
            + 'static,
    ) -> Self {
        self.rate_key_resolver = Some(Arc::new(resolver));
        self
    }

    /// Returns the shared rate-key resolver, if configured.
    pub(crate) fn rate_key_resolver(&self) -> Option<RateKeyResolver> {
        self.rate_key_resolver.as_ref().map(Arc::clone)
    }

    /// Installs a consumer rate-limit key resolver receiving `(ctx, headers, path)`.
    #[must_use]
    pub fn with_rate_key_path_resolver(
        mut self,
        resolver: impl Fn(&orion_contracts::CallContext, &BTreeMap<String, String>, &str) -> Option<String>
            + Send
            + Sync
            + 'static,
    ) -> Self {
        self.rate_key_path_resolver = Some(Arc::new(resolver));
        self
    }

    /// Returns the shared path-aware rate-key resolver, if configured.
    pub(crate) fn rate_key_path_resolver(&self) -> Option<RateKeyPathResolver> {
        self.rate_key_path_resolver.as_ref().map(Arc::clone)
    }
    /// Returns the bound external KV reference, if any.
    #[must_use]
    pub fn kv_ref(&self) -> Option<&KvRef> {
        self.kv_ref.as_ref()
    }
    /// Fills every empty slot from `other`, keeping explicitly configured
    /// entries. Used to layer profile defaults under a consumer bundle.
    pub(crate) fn fill_missing(&mut self, other: Self) {
        if self.pre_rate.is_none() {
            self.pre_rate = other.pre_rate;
        }
        if self.pre_gcra.is_none() {
            self.pre_gcra = other.pre_gcra;
        }
        if self.post_rate.is_none() {
            self.post_rate = other.post_rate;
        }
        if self.token_bucket.is_none() {
            self.token_bucket = other.token_bucket;
        }
        if self.window_limiter.is_none() {
            self.window_limiter = other.window_limiter;
        }
        if self.idempotency.is_none() {
            self.idempotency = other.idempotency;
        }
        if self.breaker.is_none() {
            self.breaker = other.breaker;
        }
        for (template, breaker) in other.route_breakers {
            self.route_breakers.entry(template).or_insert(breaker);
        }
        if self.bulkhead.is_none() {
            self.bulkhead = other.bulkhead;
        }
        if self.bruteforce.is_none() {
            self.bruteforce = other.bruteforce;
        }
        if self.kv_ref.is_none() {
            self.kv_ref = other.kv_ref;
        }
        if self.rate_key_resolver.is_none() {
            self.rate_key_resolver = other.rate_key_resolver;
        }
        if self.rate_key_path_resolver.is_none() {
            self.rate_key_path_resolver = other.rate_key_path_resolver;
        }
    }

    /// Seeds the pre-auth quota only when the consumer left it empty.
    pub(crate) fn fill_pre_rate_missing(&mut self, limiter: Arc<Mutex<RateLimiter>>) {
        if self.pre_rate.is_none() {
            self.pre_rate = Some(limiter);
        }
    }
}

impl crate::transport_profile::TransportProfile {
    /// Builds the listener-wide guard bundle for this profile, created
    /// once at composition time instead of per pipeline.
    pub(crate) fn shared_guards(&self) -> SharedGuards {
        use crate::transport_profile::{BREAKER_FAILURE_THRESHOLD, BREAKER_RESET_TIMEOUT_MS, POLICY_WINDOW_MS};
        let mut bundle = SharedGuards::new()
            .with_bulkhead(Bulkhead::new(self.in_flight().max(1)))
            .with_breaker(TripGate::new(BREAKER_FAILURE_THRESHOLD, BREAKER_RESET_TIMEOUT_MS));
        if self.rate_limit() > 0 {
            bundle = bundle.with_pre_rate_limiter(RateLimiter::new(self.rate_limit(), POLICY_WINDOW_MS));
        }
        if self.family().supports_idempotency() {
            bundle = bundle.with_idempotency(IdempotencyGuard::new(POLICY_WINDOW_MS));
        }
        bundle
    }
}

impl SharedGuards {
    /// Returns a notice when configured guards lack an external KV reference.
    ///
    /// Guards stay usable but their counters are local to one replica until a
    /// reference is bound with [`Self::with_kv_ref`].
    #[must_use]
    pub fn degradation_notice(&self) -> Option<DegradeNotice> {
        let has_guards = self.pre_rate.is_some()
            || self.post_rate.is_some()
            || self.token_bucket.is_some()
            || self.window_limiter.is_some()
            || self.idempotency.is_some()
            || self.breaker.is_some()
            || self.bulkhead.is_some()
            || self.bruteforce.is_some();
        (has_guards && self.kv_ref.is_none()).then_some(DegradeNotice::LocalOnly)
    }
    /// Returns the shared pre-authentication quota, if configured.
    #[must_use]
    pub fn pre_rate_limiter(&self) -> Option<Shared<RateLimiter>> {
        self.pre_rate
            .as_ref()
            .map(|slot| Shared::Shared(Arc::clone(slot)))
    }
    /// Returns the shared GCRA pre-authentication quota, if configured.
    #[must_use]
    pub fn pre_gcra_limiter(&self) -> Option<Shared<GcraLimiter>> {
        self.pre_gcra
            .as_ref()
            .map(|slot| Shared::Shared(Arc::clone(slot)))
    }
    /// Returns the shared post-authentication quota, if configured.
    #[must_use]
    pub fn post_rate_limiter(&self) -> Option<Shared<RateLimiter>> {
        self.post_rate
            .as_ref()
            .map(|slot| Shared::Shared(Arc::clone(slot)))
    }
    /// Returns the shared token-bucket quota, if configured.
    #[must_use]
    pub fn token_bucket_limiter(&self) -> Option<Shared<TokenBucketLimiter>> {
        self.token_bucket.as_ref().map(|slot| Shared::Shared(Arc::clone(slot)))
    }
    /// Returns the shared sliding-window quota, if configured.
    #[must_use]
    pub fn sliding_window_limiter(&self) -> Option<Shared<SlidingWindowLimiter>> {
        self.window_limiter.as_ref().map(|slot| Shared::Shared(Arc::clone(slot)))
    }
    /// Returns the shared idempotency guard, if configured.
    #[must_use]
    pub fn idempotency_guard(&self) -> Option<Shared<IdempotencyGuard>> {
        self.idempotency
            .as_ref()
            .map(|slot| Shared::Shared(Arc::clone(slot)))
    }
    /// Returns the shared circuit breaker, if configured.
    #[must_use]
    pub fn circuit_breaker(&self) -> Option<Shared<TripGate>> {
        self.breaker
            .as_ref()
            .map(|slot| Shared::Shared(Arc::clone(slot)))
    }
    /// Returns the shared concurrency bulkhead, if configured.
    #[must_use]
    pub fn concurrency_bulkhead(&self) -> Option<Shared<Bulkhead>> {
        self.bulkhead
            .as_ref()
            .map(|slot| Shared::Shared(Arc::clone(slot)))
    }
    /// Returns the shared brute-force protector, if configured.
    #[must_use]
    pub fn brute_force_protector(&self) -> Option<Shared<BruteForceProtector>> {
        self.bruteforce
            .as_ref()
            .map(|slot| Shared::Shared(Arc::clone(slot)))
    }
    /// Names every configured entry, for tests and diagnostics.
    #[must_use]
    pub fn configured(&self) -> BTreeMap<&'static str, bool> {
        BTreeMap::from([
            ("pre_rate", self.pre_rate.is_some()),
            ("post_rate", self.post_rate.is_some()),
            ("token_bucket", self.token_bucket.is_some()),
            ("window_limiter", self.window_limiter.is_some()),
            ("idempotency", self.idempotency.is_some()),
            ("breaker", self.breaker.is_some()),
            ("bulkhead", self.bulkhead.is_some()),
            ("bruteforce", self.bruteforce.is_some()),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::{DegradeNotice, KvRef, SharedGuards};
    use orion_resilience::RateLimiter;

    #[test]
    fn missing_kv_degrades_locally_with_notice() {
        let local = SharedGuards::new().with_pre_rate_limiter(RateLimiter::new(2, 60_000));
        assert_eq!(local.degradation_notice(), Some(DegradeNotice::LocalOnly));
        assert!(
            local.pre_rate_limiter().is_some(),
            "local guard stays usable without kv"
        );
        assert_eq!(
            local.degradation_notice().map(|notice| notice.to_string()),
            Some(
                "external kv reference missing; policy counters are local to this replica"
                    .to_owned()
            ),
            "notice text is observable"
        );

        let shared = SharedGuards::new()
            .with_pre_rate_limiter(RateLimiter::new(2, 60_000))
            .with_kv_ref(KvRef::new("shared-cache"));
        assert_eq!(shared.degradation_notice(), None, "bound kv removes the notice");
        assert_eq!(shared.kv_ref().map(KvRef::name), Some("shared-cache"));

        let empty = SharedGuards::new();
        assert_eq!(
            empty.degradation_notice(),
            None,
            "empty bundle needs no notice"
        );
    }
}
