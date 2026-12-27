//! Uniform response, bandwidth and memory quotas shared by transport families.
//!
//! The three primitives come from `orion-resilience`; this module only gives
//! every transport profile the same shape without adding dependencies.

use std::sync::Arc;

use orion_contracts::{DomainError, ErrorKind};
use orion_resilience::{BandwidthQuota, StreamMemoryBudget};

use crate::builder::AppBuilder;
use crate::pipeline::Pipeline;
use crate::transport_profile::{TransportFamily, TransportProfile};

/// O(1) quota triple applied identically to every transport family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UniformQuota {
    max_response_bytes: u64,
    bandwidth: BandwidthQuota,
    memory: StreamMemoryBudget,
}

impl UniformQuota {
    /// Creates a quota with a response ceiling, a byte rate and an in-flight cap.
    #[must_use]
    pub const fn new(max_response_bytes: u64, bytes_per_sec: u64, max_in_flight: u64) -> Self {
        Self {
            max_response_bytes,
            bandwidth: BandwidthQuota::new(bytes_per_sec),
            memory: StreamMemoryBudget::new(max_in_flight),
        }
    }

    /// Returns the response ceiling in bytes.
    #[must_use]
    pub const fn max_response_bytes(self) -> u64 {
        self.max_response_bytes
    }

    /// Charges one inbound chunk against the bandwidth and memory budgets.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when either O(1) budget is exhausted.
    pub fn charge(&mut self, bytes: u64, now_ms: u64) -> Result<(), DomainError> {
        // Reserve memory first and compensate on bandwidth failure so a
        // rejected charge never consumes either budget (atomic charge).
        self.memory.try_reserve(bytes)?;
        if let Err(error) = self.bandwidth.try_consume(bytes, now_ms) {
            self.memory.release(bytes);
            return Err(error.into());
        }
        Ok(())
    }

    /// Returns the in-flight bytes currently reserved.
    #[must_use]
    pub const fn in_use(self) -> u64 {
        self.memory.in_use()
    }

    /// Releases in-flight memory after a chunk has been handled.
    pub fn release(&mut self, bytes: u64) {
        self.memory.release(bytes);
    }

    /// Checks an outbound payload against the response ceiling.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when `bytes` exceeds the ceiling.
    pub fn check_response(self, bytes: u64) -> Result<(), DomainError> {
        if bytes > self.max_response_bytes {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "UNIFORM_RESPONSE_LIMIT",
                "response exceeds the transport quota",
            ));
        }
        Ok(())
    }
}

impl AppBuilder {
    /// Selects the transport family whose uniform profile is installed on build.
    #[must_use]
    pub fn with_transport_family(mut self, family: TransportFamily) -> Self {
        self.transport_family = Some(family);
        self
    }

    /// Installs an explicit transport profile (full override of the family preset).
    #[must_use] pub fn with_transport_profile(mut self, profile: crate::transport_profile::TransportProfile) -> Self { self.transport_profile = Some(profile); self }

    /// Sets the admin listener connection cap (`0` = default).
    #[must_use] pub const fn with_admin_max_connections(mut self, max_connections: usize) -> Self { self.admin_max_connections = max_connections; self }

    /// Sets the admin listener per-request body cap (`0` = 64 KiB default).
    #[must_use] pub const fn with_admin_max_body_bytes(mut self, max_body_bytes: usize) -> Self { self.admin_max_body_bytes = max_body_bytes; self }

    /// Sets seconds between admin profile captures (`0` = 60 s default).
    #[must_use] pub const fn with_profile_cooldown_secs(mut self, secs: u64) -> Self { self.profile_cooldown_secs = secs; self }

    /// Wires a consumer profile capture port into the admin listener (`/debug/pprof/*`).
    #[must_use] pub fn with_profiler(mut self, profiler: Arc<dyn crate::profiling::ProfileCapturePort>) -> Self { self.profiler = Some(profiler); self }
}

/// Installs the selected family's uniform profile on every pipeline the factory builds.
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
/// use orion_server::{Pipeline, TransportFamily, transport_quotas::apply_family};
///
/// let factory = apply_family(Arc::new(Pipeline::new), Some(TransportFamily::Udp));
/// let _ = factory();
/// ```
pub fn apply_family(
    factory: Arc<dyn Fn() -> Pipeline + Send + Sync>,
    family: Option<TransportFamily>,
) -> Arc<dyn Fn() -> Pipeline + Send + Sync> {
    apply_family_and_profile(factory, family, None)
}

/// Installs an explicit transport profile when present, else the family preset.
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
/// use orion_server::{Pipeline, TransportFamily, transport_quotas::apply_family_and_profile};
///
/// let factory = apply_family_and_profile(Arc::new(Pipeline::new), Some(TransportFamily::Udp), None);
/// let _ = factory();
/// ```
pub fn apply_family_and_profile(
    factory: Arc<dyn Fn() -> Pipeline + Send + Sync>,
    family: Option<TransportFamily>,
    profile: Option<TransportProfile>,
) -> Arc<dyn Fn() -> Pipeline + Send + Sync> {
    let selected = profile.or_else(|| family.map(TransportProfile::for_family));
    match selected {
        Some(profile) => Arc::new(move || profile.configure(factory())),
        None => factory,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejected_memory_charge_leaves_bandwidth_untouched() {
        let mut quota = UniformQuota::new(10_000, 100, 50);
        assert!(quota.charge(60, 0).is_err(), "over the memory cap");
        assert!(quota.charge(50, 0).is_ok(), "full bandwidth rate still available");
        assert_eq!(quota.in_use(), 50, "only the admitted charge holds memory");
    }

    #[test]
    fn rejected_bandwidth_charge_releases_memory() {
        let mut quota = UniformQuota::new(10_000, 100, 1_000);
        quota.charge(80, 0).expect("first charge");
        assert!(quota.charge(30, 0).is_err(), "over the bandwidth rate");
        assert_eq!(quota.in_use(), 80, "failed charge holds no memory");
        assert!(quota.charge(20, 0).is_ok(), "remaining rate still chargeable");
        assert_eq!(quota.in_use(), 100);
    }
}
