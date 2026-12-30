//! Opt-in `HEAD` route exposure mode for [`crate::rest_router::RestRouterInvoker`].

/// Controls whether `GET` routes automatically answer `HEAD` requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum ExposeHeadRoutes {
    /// Disable automatic `HEAD` fallback for `GET` routes (unmatched `HEAD` returns `405`).
    Disabled,
    /// Answer `HEAD` requests using matching `GET` routes with `Content-Length` and empty body (default).
    #[default]
    Enabled,
}

impl crate::rest_router::RestRouterInvoker {
    /// Configures whether `GET` routes automatically answer `HEAD` requests (default `Enabled`).
    #[must_use]
    pub const fn with_expose_head_routes(mut self, mode: ExposeHeadRoutes) -> Self {
        self.expose_head = mode;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::ExposeHeadRoutes;
    use crate::rest_router::RestRouterInvoker;
    use orion_contracts::{CallContext, CancellationToken, CorrelationId, OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid};
    use std::collections::BTreeMap;

    #[test]
    fn expose_head_routes_controls_automatic_get_head_fallback() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
        rt.block_on(async {
            let ctx = CallContext::new(TenantScope::Global, CorrelationId::new(Uuid::from_bytes([9; 16])), CancellationToken::new(), ReadConsistency::Primary, ProjectionRole::Public);
            let call = || OperationCall { operation: String::from("HEAD /items"), payload: Vec::new(), metadata: BTreeMap::new() };
            let enabled = RestRouterInvoker::new()
                .with_expose_head_routes(ExposeHeadRoutes::Enabled)
                .get("/items", |_req| Box::pin(async { Ok(OperationOutput { status: 200, payload: b"hello".to_vec(), metadata: BTreeMap::new() }) }));
            let out = enabled.invoke(&ctx, call()).await.expect("HEAD enabled ok");
            assert_eq!(out.metadata.get("content-length").map(String::as_str), Some("5"));
            assert_eq!(out.payload.len(), 0);

            let disabled = RestRouterInvoker::new()
                .with_expose_head_routes(ExposeHeadRoutes::Disabled)
                .get("/items", |_req| Box::pin(async { Ok(OperationOutput { status: 200, payload: b"hello".to_vec(), metadata: BTreeMap::new() }) }));
            let denied = disabled.invoke(&ctx, call()).await.expect("HEAD disabled returns 405");
            assert_eq!(denied.status, 405);
            assert_eq!(denied.metadata.get("allow").map(String::as_str), Some("GET"));
        });
    }
}
