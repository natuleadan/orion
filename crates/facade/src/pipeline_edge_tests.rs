//! Edge validation tests for case-insensitive headers.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use orion_contracts::{
        CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind, OperationCall,
        OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid,
    };

    use crate::pipeline_edge::validate_edge;
    use crate::pipeline_request::PipelineRequest;

    #[derive(Debug)]
    struct Noop;

    impl OperationInvoker for Noop {
        fn invoke<'a>(
            &'a self,
            _ctx: &'a CallContext,
            _call: OperationCall,
        ) -> orion_contracts::BoxFuture<'a, Result<OperationOutput, DomainError>> {
            Box::pin(async { Ok(OperationOutput { status: 200, payload: Vec::new(), metadata: BTreeMap::new() }) })
        }
    }

    #[test]
    fn uppercase_origin_header_is_still_validated() {
        let ctx = CallContext::new(
            TenantScope::Global,
            CorrelationId::new(Uuid::from_bytes([8; 16])),
            CancellationToken::new(),
            ReadConsistency::Primary,
            ProjectionRole::Public,
        );
        let call = OperationCall {
            operation: String::from("orders.create"),
            payload: Vec::new(),
            metadata: BTreeMap::new(),
        };
        let headers = BTreeMap::from([(
            String::from("ORIGIN"),
            String::from("https://evil.example.org"),
        )]);
        let request = PipelineRequest::new(&ctx, &call, &Noop, &headers, "POST", "/orders");
        let allowed = vec![String::from("https://app.example.com")];
        let err = validate_edge(&request, None, Some(&allowed)).expect_err("origin rejected");
        assert_eq!(err.kind(), ErrorKind::Forbidden);
    }

    #[test]
    fn host_header_mismatch_and_userinfo_spoofing_are_rejected() {
        let ctx = CallContext::new(
            TenantScope::Global,
            CorrelationId::new(Uuid::from_bytes([9; 16])),
            CancellationToken::new(),
            ReadConsistency::Primary,
            ProjectionRole::Public,
        );
        let call = OperationCall {
            operation: String::from("orders.list"),
            payload: Vec::new(),
            metadata: BTreeMap::new(),
        };
        let hosts = orion_security::AllowedHosts::new(["*.example.com"]);

        let mismatch_headers = BTreeMap::from([(String::from("Host"), String::from("admin.example.com"))]);
        let mismatch_req = PipelineRequest::new(&ctx, &call, &Noop, &mismatch_headers, "GET", "/orders")
            .with_host("api.example.com");
        assert!(
            validate_edge(&mismatch_req, Some(&hosts), None).is_err(),
            "conflicting Host header and request.host() must be rejected",
        );

        let userinfo_headers = BTreeMap::from([(String::from("Host"), String::from("evil.com@api.example.com"))]);
        let userinfo_req = PipelineRequest::new(&ctx, &call, &Noop, &userinfo_headers, "GET", "/orders");
        assert!(
            validate_edge(&userinfo_req, Some(&hosts), None).is_err(),
            "userinfo @ in Host header must be rejected",
        );

        let dup_headers = BTreeMap::from([
            (String::from("Host"), String::from("api.example.com")),
            (String::from("host"), String::from("evil.com")),
        ]);
        let dup_req = PipelineRequest::new(&ctx, &call, &Noop, &dup_headers, "GET", "/orders");
        assert!(
            validate_edge(&dup_req, Some(&hosts), None).is_err(),
            "case-duplicate Host headers must be rejected",
        );
    }
}
