//! Uniform quota installation and enforcement for [`Pipeline`].

use orion_contracts::DomainError;

use super::Pipeline;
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

    /// Checks an outbound payload against the response ceiling.
    pub(crate) fn check_uniform_egress(&self, bytes: usize) -> Result<(), DomainError> {
        if let Some(quota) = self.uniform_quota {
            quota.check_response(u64::try_from(bytes).unwrap_or(u64::MAX))
        } else {
            Ok(())
        }
    }
}
