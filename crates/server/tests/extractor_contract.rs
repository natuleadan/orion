//! Serving-layer extractor contract: repeated extraction never consumes the payload.

use std::collections::BTreeMap;

use orion_contracts::{
    CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind, OperationCall,
    ProjectionRole, ReadConsistency, TenantScope, Uuid,
};
use orion_server::extractors::CallExtractor;

#[derive(Debug, PartialEq, Eq)]
struct BodyDigest(String);

impl CallExtractor for BodyDigest {
    fn extract_from_call(
        _ctx: &CallContext,
        call: &OperationCall,
        _headers: &BTreeMap<String, String>,
    ) -> Result<Self, DomainError> {
        let text = core::str::from_utf8(&call.payload)
            .map_err(|_err| DomainError::new(ErrorKind::InvalidInput, "BODY_UTF8", "body is not utf8"))?;
        if text.is_empty() {
            return Err(DomainError::new(ErrorKind::InvalidInput, "BODY_EMPTY", "body required"));
        }
        Ok(Self(text.to_owned()))
    }
}

fn context() -> CallContext {
    CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([23; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    )
}

#[test]
fn repeated_extractors_never_consume_or_mutate_the_call_payload() {
    let ctx = context();
    let call = OperationCall {
        operation: String::from("POST /orders"),
        payload: b"payload-bytes".to_vec(),
        metadata: BTreeMap::new(),
    };
    let headers = BTreeMap::new();
    let first = BodyDigest::extract_from_call(&ctx, &call, &headers).expect("first extraction");
    let second = BodyDigest::extract_from_call(&ctx, &call, &headers).expect("second extraction");
    assert_eq!(first, second, "repeated extraction is stable");
    assert_eq!(call.payload, b"payload-bytes", "extractor never drains the operation payload");

    let empty = OperationCall { payload: Vec::new(), ..call };
    let error = BodyDigest::extract_from_call(&ctx, &empty, &headers).expect_err("empty body rejects");
    assert_eq!(error.code(), "BODY_EMPTY");
}
