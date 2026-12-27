//! Per-request CSP nonces generated from shared pipeline entropy.

use std::sync::{Arc, Mutex};

use orion_contracts::{CallContext, EntropySource};

use super::Pipeline;
use crate::route_policies::RoutePolicy;

/// Request extension carrying the CSP nonce minted before handler execution.
#[derive(Debug, Clone)]
pub(crate) struct CspNonce(pub(crate) Arc<str>);

/// Shared entropy handle for pipeline clones created by one factory.
pub(crate) type SharedCspEntropy = Arc<Mutex<Box<dyn EntropySource + Send>>>;

struct BorrowedEntropy<'a>(&'a mut dyn EntropySource);

impl EntropySource for BorrowedEntropy<'_> {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.fill_bytes(dest);
    }
}

impl Pipeline {
    /// Shares an entropy source across pipelines; required for `csp_nonce` routes.
    #[must_use]
    pub fn with_csp_nonce_entropy(mut self, entropy: SharedCspEntropy) -> Self {
        self.csp_nonce_entropy = Some(entropy);
        self
    }

    pub(super) fn attach_csp_nonce(
        &self,
        ctx: CallContext,
        route: Option<(&str, &RoutePolicy)>,
    ) -> CallContext {
        let Some(policy) = route.map(|(_, policy)| policy) else {
            return ctx;
        };
        if !policy.csp_nonce || policy.csp.is_none() {
            return ctx;
        }
        let Some(entropy) = self.csp_nonce_entropy.as_ref() else {
            return ctx;
        };
        let mut guard = match entropy.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut adapter = BorrowedEntropy(&mut **guard);
        let nonce = orion_security::nonce_from_entropy(&mut adapter);
        ctx.with_extension(CspNonce(Arc::from(nonce.as_str())))
    }
}
