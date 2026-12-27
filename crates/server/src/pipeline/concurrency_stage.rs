//! Global and per-route concurrency permit acquisition for stage 6.

use orion_contracts::DomainError;
use orion_resilience::BulkheadPermit;

use crate::route_policies::RoutePolicy;

use super::Pipeline;

impl Pipeline {
    /// Acquires the global bulkhead first, then the route bulkhead when set.
    ///
    /// Both permits are RAII and released on drop, including cancellation,
    /// timeout and panic unwinds. A route refusal releases the global permit
    /// before returning the typed `BulkheadFull` error.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`Unavailable`/`RES_BULKHEAD_FULL`) when either
    /// bulkhead or the load shedder rejects admission.
    pub(super) fn acquire_concurrency(
        &mut self,
        route: Option<&RoutePolicy>,
    ) -> Result<(Option<BulkheadPermit>, Option<BulkheadPermit>), DomainError> {
        if let Some(ref shedder) = self.shedder {
            let in_flight = self.bulkhead.as_mut().map_or(0, |shared| shared.lock().active());
            shedder.admit(in_flight).map_err(DomainError::from)?;
        }
        let global = match self.bulkhead.as_mut() {
            Some(shared) => Some(shared.lock().try_acquire().map_err(DomainError::from)?),
            None => None,
        };
        let route_permit = match route.and_then(|policy| policy.bulkhead.as_ref()) {
            Some(bulkhead) => Some(bulkhead.try_acquire().map_err(DomainError::from)?),
            None => None,
        };
        Ok((global, route_permit))
    }
}
