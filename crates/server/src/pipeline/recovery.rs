//! Route-scoped and global error recovery for terminal outcomes.

use orion_contracts::{DomainError, OperationOutput};

use super::PipelineRequest;
use super::Pipeline;
use crate::route_policies::RoutePolicy;

impl Pipeline {
    /// Offers an error outcome to the route recoverer first, then global
    /// recoverers in reverse registration order; the first recovery wins.
    pub(super) async fn apply_error_recoverers(
        &self,
        req: &PipelineRequest<'_>,
        route: Option<&RoutePolicy>,
        outcome: &mut Result<OperationOutput, DomainError>,
    ) {
        let Err(error) = outcome else {
            return;
        };
        if req.ctx().cancellation().is_cancelled() {
            return;
        }
        let mut recovered = None;
        if let Some(recoverer) = route.and_then(|policy| policy.error_recoverer.as_ref()) {
            match super::panic_guard::catch_future_labeled("error-recoverer", self.panic_sink(), || {
                recoverer.inner().try_recover_with_headers(req.ctx(), req.headers(), error)
            })
            .await
            {
                Ok(value) => recovered = value,
                Err(panic_err) => {
                    *error = panic_err;
                    return;
                }
            }
        }
        if recovered.is_none() {
            for recoverer in self.participant_error_recoverers().iter().rev() {
                if req.ctx().cancellation().is_cancelled() {
                    break;
                }
                match super::panic_guard::catch_future_labeled("error-recoverer", self.panic_sink(), || {
                    recoverer.try_recover_with_headers(req.ctx(), req.headers(), error)
                })
                .await
                {
                    Ok(value) => recovered = value,
                    Err(panic_err) => {
                        *error = panic_err;
                        break;
                    }
                }
                if recovered.is_some() {
                    break;
                }
            }
        }
        if let Some(output) = recovered {
            *outcome = Ok(output);
        }
    }
}
