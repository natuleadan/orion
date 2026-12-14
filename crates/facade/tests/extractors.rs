#![allow(missing_docs, reason = "integration test")]

use std::collections::BTreeMap;

use orion_contracts::{
    AuthPrincipal, CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind,
    OperationCall, ProjectionRole, ReadConsistency, TenantScope, Uuid,
};
use orion_facade::{
    BearerToken, CallExtractor, JsonPayload, PageParams, PrincipalExtractor, TenantExtractor, extract,
};

fn base_ctx(tenant: TenantScope) -> CallContext {
    CallContext::new(
        tenant,
        CorrelationId::new(Uuid::from_bytes([1; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    )
}

#[test]
fn built_in_extractors_and_tuples_succeed_for_valid_inputs() {
    let tenant_id = Uuid::from_bytes([9; 16]);
    let ctx = base_ctx(TenantScope::Tenant(tenant_id))
        .with_principal(AuthPrincipal::new("alice").with_roles(vec![String::from("admin")]));
    let call = OperationCall {
        operation: String::from("orders.list"),
        payload: br#"{"filter":"open"}"#.to_vec(),
        metadata: BTreeMap::from([
            (String::from("limit"), String::from("50")),
            (String::from("offset"), String::from("10")),
        ]),
    };
    let headers = BTreeMap::from([(String::from("Authorization"), String::from("Bearer tok-123"))]);

    let (BearerToken(tok), TenantExtractor(tenant), PrincipalExtractor(principal)) =
        extract::<(BearerToken, TenantExtractor, PrincipalExtractor)>(&ctx, &call, &headers)
            .expect("tuple 3");
    assert_eq!(tok, "tok-123");
    assert_eq!(tenant, TenantScope::Tenant(tenant_id));
    assert_eq!(principal.subject(), "alice");
    assert!(principal.has_role("admin"));

    let (JsonPayload(json), page) =
        extract::<(JsonPayload, PageParams)>(&ctx, &call, &headers).expect("tuple 2");
    let orion_codec::json::JsonValue::Object(obj) = json else {
        panic!("expected json object");
    };
    assert_eq!(
        obj.get("filter"),
        Some(&orion_codec::json::JsonValue::String(String::from("open")))
    );
    assert_eq!(page, PageParams { limit: 50, offset: 10 });
}

#[test]
fn extractors_reject_missing_or_out_of_range_inputs() {
    let ctx = base_ctx(TenantScope::Global);
    let headers = BTreeMap::new();
    let bad_call = OperationCall {
        operation: String::from("orders.list"),
        payload: b"{not-json".to_vec(),
        metadata: BTreeMap::from([(String::from("limit"), String::from("101"))]),
    };

    assert_eq!(
        extract::<BearerToken>(&ctx, &bad_call, &headers)
            .expect_err("missing bearer")
            .code(),
        "EXTRACTOR_MISSING_BEARER"
    );
    assert_eq!(
        extract::<PrincipalExtractor>(&ctx, &bad_call, &headers)
            .expect_err("missing principal")
            .code(),
        "EXTRACTOR_MISSING_PRINCIPAL"
    );
    assert_eq!(
        extract::<JsonPayload>(&ctx, &bad_call, &headers)
            .expect_err("invalid json")
            .code(),
        "EXTRACTOR_INVALID_JSON"
    );
    assert_eq!(
        extract::<PageParams>(&ctx, &bad_call, &headers)
            .expect_err("limit > 100")
            .code(),
        "EXTRACTOR_LIMIT_OUT_OF_RANGE"
    );
}

#[test]
fn consumer_defined_extractor_composes_without_macros() {
    struct RequestTag(String);
    impl CallExtractor for RequestTag {
        fn extract_from_call(
            _ctx: &CallContext,
            _call: &OperationCall,
            headers: &BTreeMap<String, String>,
        ) -> Result<Self, DomainError> {
            headers
                .get("x-tag")
                .cloned()
                .map(Self)
                .ok_or_else(|| DomainError::new(ErrorKind::InvalidInput, "MISSING_TAG", "missing tag"))
        }
    }

    let ctx = base_ctx(TenantScope::Global);
    let call = OperationCall {
        operation: String::from("ping"),
        payload: Vec::new(),
        metadata: BTreeMap::new(),
    };
    let headers = BTreeMap::from([(String::from("x-tag"), String::from("canary"))]);
    let (tag, page) = extract::<(RequestTag, PageParams)>(&ctx, &call, &headers).expect("custom");
    assert_eq!(tag.0, "canary");
    assert_eq!(page, PageParams { limit: 20, offset: 0 });
}
