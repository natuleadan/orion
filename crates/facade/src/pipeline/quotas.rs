//! Uniform quota installation and enforcement for [`Pipeline`].

use orion_contracts::DomainError;

use super::Pipeline;
use orion_resilience::{SlidingWindowLimiter, TokenBucketLimiter};

use crate::shared::Shared;
use crate::transport_quotas::UniformQuota;

impl Pipeline {
    /// Installs the uniform bandwidth, memory and response quota triple.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_facade::{Pipeline, UniformQuota};
    ///
    /// let pipeline = Pipeline::new().with_uniform_quota(UniformQuota::new(1_024, 4_096, 1_024));
    /// let _ = pipeline;
    /// ```
    #[must_use]
    pub fn with_uniform_quota(mut self, quota: UniformQuota) -> Self {
        self.uniform_quota = Some(quota);
        self
    }

    /// Returns the installed uniform quota, if any.
    #[must_use]
    pub const fn uniform_quota(&self) -> Option<UniformQuota> {
        self.uniform_quota
    }

    /// Charges an inbound payload against bandwidth and in-flight memory.
    pub(crate) fn charge_uniform_ingress(
        &mut self,
        bytes: usize,
        now_ms: u64,
    ) -> Result<(), DomainError> {
        if let Some(quota) = self.uniform_quota.as_mut() {
            quota.charge(u64::try_from(bytes).unwrap_or(u64::MAX), now_ms)
        } else {
            Ok(())
        }
    }

    /// Releases in-flight memory after the handler completes.
    pub(crate) fn release_uniform_ingress(&mut self, bytes: usize) {
        if let Some(quota) = self.uniform_quota.as_mut() {
            quota.release(u64::try_from(bytes).unwrap_or(u64::MAX));
        }
    }

    /// Sets the token-bucket quota for stage 4 (opt-in; keyed by subject
    /// like the post-auth rail, skipped for anonymous calls).
    #[must_use]
    pub fn with_token_bucket(mut self, limiter: TokenBucketLimiter) -> Self {
        self.token_bucket = Some(Shared::Owned(limiter));
        self
    }

    /// Sets the sliding-window quota for stage 4 (opt-in; keyed by subject
    /// like the post-auth rail, skipped for anonymous calls).
    #[must_use]
    pub fn with_sliding_window(mut self, limiter: SlidingWindowLimiter) -> Self {
        self.window_limiter = Some(Shared::Owned(limiter));
        self
    }

    /// Consumes one token-bucket permit for the subject, if configured.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`RES_RATE_LIMITED`) when the bucket is empty.
    pub(crate) fn check_token_bucket(&mut self, subject: Option<&str>, now_ms: u64) -> Result<(), DomainError> {
        match (self.token_bucket.as_mut(), super::stages::post_auth_key(subject)) {
            (Some(bucket), Some(key)) => bucket.lock().check_and_consume(&key, now_ms).map(|_| ()).map_err(DomainError::from),
            _ => Ok(()),
        }
    }

    /// Consumes one sliding-window permit for the subject, if configured.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`RES_RATE_LIMITED`) when the window is full.
    pub(crate) fn check_sliding_window(&mut self, subject: Option<&str>, now_ms: u64) -> Result<(), DomainError> {
        match (self.window_limiter.as_mut(), super::stages::post_auth_key(subject)) {
            (Some(window), Some(key)) => window.lock().check_and_consume(&key, now_ms).map(|_| ()).map_err(DomainError::from),
            _ => Ok(()),
        }
    }

    /// Checks an outbound payload against the response ceiling.
    pub(crate) fn check_uniform_egress(&self, bytes: usize) -> Result<(), DomainError> {
        if let Some(quota) = self.uniform_quota {
            quota.check_response(u64::try_from(bytes).unwrap_or(u64::MAX))
        } else {
            Ok(())
        }
    }
}
