//! Registered mutators around outbound exchanges. Request mutators
//! run once per logical call before the first attempt; response
//! mutators run on the response-object path after decoding. A
//! mutator error aborts the call as a local client error and never
//! feeds the breaker as a server failure. The Unix-socket path is
//! excluded: mutators never run there (local trust boundary).

use std::sync::{Arc, RwLock};

use orion_contracts::DomainError;

use crate::client::OutboundHttpClient;

/// Mutable draft of one outbound request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundRequestDraft {
    /// HTTP verb token.
    pub verb: String,
    /// Full request target.
    pub target: String,
    /// Request headers in wire order.
    pub headers: Vec<(String, String)>,
    /// Request body bytes.
    pub body: Vec<u8>,
}

/// Mutable draft of one decoded outbound response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundResponseDraft {
    /// HTTP status code.
    pub status: u16,
    /// Response headers in wire order.
    pub headers: Vec<(String, String)>,
    /// Decoded response body.
    pub body: Vec<u8>,
}

/// Request mutator applied before the first attempt of a call.
pub type OutboundRequestMutator = Arc<dyn Fn(&mut OutboundRequestDraft) -> Result<(), DomainError> + Send + Sync>;

/// Response mutator applied to response-object results.
pub type OutboundResponseMutator = Arc<dyn Fn(&mut OutboundResponseDraft) -> Result<(), DomainError> + Send + Sync>;

/// Registered interceptor sets carried by [`OutboundHttpClient`].
#[derive(Default)]
pub(crate) struct OutboundInterceptors {
    pub(crate) request_mutators: RwLock<Vec<OutboundRequestMutator>>,
    pub(crate) response_mutators: RwLock<Vec<OutboundResponseMutator>>,
}

impl core::fmt::Debug for OutboundInterceptors {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("OutboundInterceptors")
            .field("request_mutators", &self.request_mutators.read().map_or(0, |slot| slot.len()))
            .field("response_mutators", &self.response_mutators.read().map_or(0, |slot| slot.len()))
            .finish()
    }
}

impl OutboundHttpClient {
    /// Appends a request mutator run once per logical call, in
    /// registration order, before the first attempt.
    #[must_use]
    pub fn with_request_mutator(self, mutator: OutboundRequestMutator) -> Self {
        if let Ok(mut slot) = self.interceptors.request_mutators.write() {
            slot.push(mutator);
        }
        self
    }

    /// Appends a response mutator run on response-object results
    /// (`fetch_response` paths) after decoding.
    #[must_use]
    pub fn with_response_mutator(self, mutator: OutboundResponseMutator) -> Self {
        if let Ok(mut slot) = self.interceptors.response_mutators.write() {
            slot.push(mutator);
        }
        self
    }

    /// Returns `true` when at least one request mutator is registered.
    #[must_use]
    pub(crate) fn has_request_mutators(&self) -> bool {
        self.interceptors.request_mutators.read().is_ok_and(|slot| !slot.is_empty())
    }

    /// Runs the registered request mutators in registration order.
    pub(crate) fn apply_request_mutators(&self, draft: &mut OutboundRequestDraft) -> Result<(), DomainError> {
        let mutators = self.interceptors.request_mutators.read().map_err(|_e| {
            DomainError::new(ErrorKind::Internal, "OUTBOUND_INTERCEPTOR_LOCK", "outbound interceptor registry lock poisoned")
        })?;
        for mutator in mutators.iter() {
            mutator(draft)?;
        }
        Ok(())
    }

    /// Runs the registered response mutators in registration order.
    pub(crate) fn apply_response_mutators(&self, draft: &mut OutboundResponseDraft) -> Result<(), DomainError> {
        let mutators = self.interceptors.response_mutators.read().map_err(|_e| {
            DomainError::new(ErrorKind::Internal, "OUTBOUND_INTERCEPTOR_LOCK", "outbound interceptor registry lock poisoned")
        })?;
        for mutator in mutators.iter() {
            mutator(draft)?;
        }
        Ok(())
    }
}

use orion_contracts::ErrorKind;
