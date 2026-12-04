//! Deferred registration of extra HTTP protocol adapters.

use crate::builder::AppBuilder;
use crate::mux::{HttpProtocolAdapter, ProtocolMux};

/// Registers deferred adapters on the final mux, after any injected mux.
pub(crate) fn register_extra(
    mux: &mut ProtocolMux,
    adapters: Vec<Box<dyn HttpProtocolAdapter>>,
) {
    for adapter in adapters {
        mux.register_http(adapter);
    }
}

impl AppBuilder {
    /// Adds an HTTP protocol adapter to the final composition.
    pub(crate) fn with_http_adapter(
        mut self,
        adapter: Box<dyn HttpProtocolAdapter>,
    ) -> Self {
        self.extra_http.push(adapter);
        self
    }
}
