//! Pagination and required-cookie extractors through the public surface.

use orion_contracts::PageRequest;
use orion_transport_rest::request_extractor::{
    RequestExtractor, PaginationQuery, TransformedQueryParam, RequiredCookie, run_extractor,
};
use orion_transport_rest::extract::SharedBody;
use orion_transport_rest::{HttpMethod, HttpRequest, RestError, parse_int};

fn get_request(query: &str, headers: &[(String, String)]) -> HttpRequest {
    HttpRequest::new(HttpMethod::Get, "/items", query, headers, b"", 0)
}

#[test]
fn pagination_defaults_and_explicit_windows() {
    let bare = get_request("", &[]);
    let defaults = run_extractor::<PaginationQuery>(&bare).expect("defaults");
    assert_eq!(defaults.offset(), 0);
    assert_eq!(defaults.limit(), PaginationQuery::DEFAULT_LIMIT);
    assert_eq!(
        defaults.request(),
        PageRequest::new(0, PaginationQuery::DEFAULT_LIMIT, PaginationQuery::MAX_LIMIT)
            .expect("valid window")
    );

    let explicit = get_request("offset=40&limit=10", &[]);
    let page = run_extractor::<PaginationQuery>(&explicit).expect("explicit window");
    assert_eq!((page.offset(), page.limit()), (40, 10));
}

#[test]
fn pagination_rejects_invalid_windows() {
    let over_max = get_request("limit=1001", &[]);
    assert_eq!(
        run_extractor::<PaginationQuery>(&over_max),
        Err(RestError::BadRequest("pagination limit exceeds maximum page size"))
    );
    let zero = get_request("limit=0", &[]);
    assert_eq!(
        run_extractor::<PaginationQuery>(&zero),
        Err(RestError::BadRequest("pagination limit must be at least 1"))
    );
    let at_max = get_request("limit=1000", &[]);
    assert_eq!(
        run_extractor::<PaginationQuery>(&at_max).expect("at max").limit(),
        1000,
        "limit at the maximum is accepted"
    );
    let negative_limit = get_request("limit=-1", &[]);
    assert_eq!(
        run_extractor::<PaginationQuery>(&negative_limit),
        Err(RestError::BadRequest("invalid pagination limit"))
    );
    let duplicated = get_request("offset=1&offset=2", &[]);
    assert_eq!(
        run_extractor::<PaginationQuery>(&duplicated),
        Err(RestError::BadRequest("duplicate query parameter rejected"))
    );
    let negative = get_request("offset=-1", &[]);
    assert_eq!(
        run_extractor::<PaginationQuery>(&negative),
        Err(RestError::BadRequest("invalid pagination offset"))
    );
    let invalid = get_request("offset=abc", &[]);
    assert_eq!(
        run_extractor::<PaginationQuery>(&invalid),
        Err(RestError::BadRequest("invalid integer parameter"))
    );
}

#[test]
fn required_cookie_decides_missing_as_400() {
    let headers = vec![
        (String::from("Cookie"), String::from("session=abc; dark")),
        (String::from("cookie"), String::from("theme=deep")),
    ];
    let required = RequiredCookie::new("session");
    assert_eq!(required.extract(&headers), Ok(String::from("abc")));
    assert_eq!(RequiredCookie::new("dark").extract(&headers), Ok(String::new()), "bare cookie is present-empty");
    assert_eq!(
        RequiredCookie::new("missing").extract(&headers),
        Err(RestError::BadRequest("missing required cookie"))
    );
}

#[test]
fn cookie_wrapper_composes_through_the_trait() {
    #[derive(Debug, PartialEq, Eq)]
    struct SessionCookie(String);

    impl RequestExtractor for SessionCookie {
        type Output = Self;
        type Rejection = RestError;

        fn extract(
            request: &HttpRequest,
            _body: &orion_transport_rest::extract::SharedBody,
        ) -> Result<Self::Output, Self::Rejection> {
            RequiredCookie::new("session").extract(request.headers()).map(Self)
        }
    }

    let headers = vec![(String::from("Cookie"), String::from("session=tok-1"))];
    let req = get_request("", &headers);
    assert_eq!(
        run_extractor::<SessionCookie>(&req),
        Ok(SessionCookie(String::from("tok-1")))
    );
    let bare = get_request("", &[]);
    assert_eq!(
        run_extractor::<SessionCookie>(&bare),
        Err(RestError::BadRequest("missing required cookie"))
    );
}



fn request(query: &str, body: &[u8]) -> HttpRequest {
    HttpRequest::new(HttpMethod::Post, "/items", query, &[], body, 0)
}

#[test]
fn piped_query_param_parses_defaults_and_rejects() {
    let req = request("page=42", b"");
    assert_eq!(TransformedQueryParam::new("page", parse_int::<String>()).extract(&req), Ok(42));

    let missing = request("", b"");
    assert_eq!(
        TransformedQueryParam::new("page", parse_int::<String>().with_default(7)).extract(&missing),
        Ok(7),
        "missing parameter falls back through the pipe default"
    );
    assert_eq!(
        TransformedQueryParam::new("page", parse_int::<String>()).extract(&missing),
        Err(RestError::BadRequest("empty parameter")),
        "missing parameter without a default rejects through the pipe"
    );

    let empty_value = request("page=", b"");
    assert_eq!(
        TransformedQueryParam::new("page", parse_int::<String>().with_default(7)).extract(&empty_value),
        Ok(7),
        "present-but-empty takes the same default branch as missing"
    );

    let invalid = request("page=abc", b"");
    assert_eq!(
        TransformedQueryParam::new("page", parse_int::<String>()).extract(&invalid),
        Err(RestError::BadRequest("invalid integer parameter")),
        "pipe conversion failure rejects"
    );

    let duplicated = request("page=1&page=2", b"");
    assert_eq!(
        TransformedQueryParam::new("page", parse_int::<String>()).extract(&duplicated),
        Err(RestError::BadRequest("duplicate query parameter rejected")),
        "strict query parser rejects duplicates before the pipe"
    );
}

#[test]
fn multiple_extractors_share_one_body_without_consumption() {
    let req = request("", br#"{"a":1}"#);
    let body = SharedBody::from_request(&req);
    let shared = SharedBody::extract(&req, &body).expect("shared clone");
    assert_eq!(shared.raw_bytes(), br#"{"a":1}"#);
    let bytes = Vec::<u8>::extract(&req, &body).expect("bytes copy");
    assert_eq!(bytes, br#"{"a":1}"#);
    let text = String::extract(&req, &body).expect("text");
    assert_eq!(text, r#"{"a":1}"#);
    assert_eq!(body.raw_bytes(), br#"{"a":1}"#, "body still intact after three extractions");
}

#[test]
fn string_extractor_rejects_invalid_utf8() {
    let req = request("", &[0xff, 0xfe]);
    assert_eq!(
        run_extractor::<String>(&req),
        Err(RestError::BadRequest("body is not utf-8 text"))
    );
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<TransformedQueryParam<String, i64>>();
};

#[test]
fn wrapper_newtype_composes_pipe_through_the_trait() {
    #[derive(Debug, PartialEq, Eq)]
    struct Page(i64);

    impl RequestExtractor for Page {
        type Output = Self;
        type Rejection = RestError;

        fn extract(
            request: &HttpRequest,
            _body: &SharedBody,
        ) -> Result<Self::Output, Self::Rejection> {
            TransformedQueryParam::new("page", parse_int::<String>())
                .extract(request)
                .map(Self)
        }
    }

    assert_eq!(run_extractor::<Page>(&request("page=3", b"")), Ok(Page(3)));
    assert_eq!(
        run_extractor::<Page>(&request("page=abc", b"")),
        Err(RestError::BadRequest("invalid integer parameter")),
        "pipe validation cannot be skipped by the wrapper"
    );
    assert_eq!(
        run_extractor::<Page>(&request("page=1&page=2", b"")),
        Err(RestError::BadRequest("duplicate query parameter rejected"))
    );
    assert_eq!(
        run_extractor::<Page>(&request("", b"")),
        Err(RestError::BadRequest("empty parameter"))
    );
}

#[test]
fn custom_header_extractor_reports_its_rejection() {
    #[derive(Debug, PartialEq, Eq)]
    struct Tenant(String);

    impl RequestExtractor for Tenant {
        type Output = Self;
        type Rejection = RestError;

        fn extract(
            request: &HttpRequest,
            _body: &SharedBody,
        ) -> Result<Self::Output, Self::Rejection> {
            request
                .header("x-tenant")
                .map(|value| Self(String::from(value)))
                .ok_or(RestError::BadRequest("missing tenant header"))
        }
    }

    let req = HttpRequest::new(
        HttpMethod::Get,
        "/items",
        "",
        &[(String::from("X-Tenant"), String::from("acme"))],
        b"",
        0,
    );
    assert_eq!(run_extractor::<Tenant>(&req), Ok(Tenant(String::from("acme"))));
    let bare = request("", b"");
    assert_eq!(
        run_extractor::<Tenant>(&bare),
        Err(RestError::BadRequest("missing tenant header"))
    );
}

static BODY_STR: orion_contracts::SchemaNode = orion_contracts::SchemaNode::Primitive(
    orion_contracts::PrimitiveKind::Str,
);
static BODY_FIELDS: &[orion_contracts::FieldDescriptor] = &[orion_contracts::FieldDescriptor {
    name: "name",
    alias: None,
    schema: &BODY_STR,
    presence: orion_contracts::Presence::Required,
    sensitivity: orion_contracts::Sensitivity::Normal,
    constraints: &[orion_contracts::Constraint::NonBlank],
    default_value: None,
    min_role: orion_contracts::ProjectionRole::Public,
}];
static BODY_SCHEMA: orion_contracts::SchemaDescriptor = orion_contracts::SchemaDescriptor {
    name: "Body",
    unknown_fields: orion_contracts::UnknownFieldsPolicy::Reject,
    fields: BODY_FIELDS,
};

#[test]
fn schema_validated_body_parses_rejects_and_reports_codes() {
    use orion_transport_rest::SchemaValidatedBody;
    use orion_transport_rest::extract::SharedBody;

    let body = SharedBody::from_request(&HttpRequest::new(
        HttpMethod::Post,
        "/items",
        "",
        &[],
        br#"{"name":"amy"}"#,
        0,
    ));
    let json = SchemaValidatedBody::new(&BODY_SCHEMA)
        .extract(&body)
        .expect("valid body passes");
    assert_eq!(
        orion_codec::to_json_string(&json).expect("render"),
        r#"{"name":"amy"}"#
    );

    let blank = SharedBody::from_request(&HttpRequest::new(
        HttpMethod::Post,
        "/items",
        "",
        &[],
        br#"{"name":" "}"#,
        0,
    ));
    let err = SchemaValidatedBody::new(&BODY_SCHEMA)
        .extract(&blank)
        .expect_err("blank name rejects");
    assert_eq!(err.code(), "CONSTRAINT_NON_BLANK");
    assert_eq!(err.kind().http_status(), 422);

    let missing = SharedBody::from_request(&HttpRequest::new(
        HttpMethod::Post,
        "/items",
        "",
        &[],
        b"{}",
        0,
    ));
    let err = SchemaValidatedBody::new(&BODY_SCHEMA)
        .extract(&missing)
        .expect_err("missing required field rejects");
    assert_eq!(err.code(), "VALIDATION_REQUIRED");

    let plain = SharedBody::from_request(&HttpRequest::new(
        HttpMethod::Post,
        "/items",
        "",
        &[],
        b"plain",
        0,
    ));
    let err = SchemaValidatedBody::new(&BODY_SCHEMA)
        .extract(&plain)
        .expect_err("non-json body rejects");
    assert_eq!(err.code(), "VALIDATION_BODY_JSON");
}


use std::sync::Arc;

use orion_crypto::{AeadCipher, BODY_ENCRYPTION_REQUEST_AAD, SecretBytes};
use orion_transport_rest::EncryptedBody;

fn sealed(cipher: &AeadCipher, plaintext: &[u8]) -> Vec<u8> {
    cipher
        .seal_v1(&[3_u8; 24], BODY_ENCRYPTION_REQUEST_AAD, plaintext)
        .expect("seal")
}

fn body_of(bytes: &[u8]) -> SharedBody {
    let request = HttpRequest::new(HttpMethod::Post, "/items", "", &[], bytes, 0);
    SharedBody::from_request(&request)
}

#[test]
fn decrypts_roundtrip_and_rejects_tamper_and_oversize() {
    let cipher = Arc::new(AeadCipher::new(1, SecretBytes::new([9_u8; 32])));
    let envelope = sealed(&cipher, b"hello body");
    let extractor = EncryptedBody::new(Arc::clone(&cipher));
    assert_eq!(extractor.extract(&body_of(&envelope)), Ok(b"hello body".to_vec()));

    let mut tampered = envelope.clone();
    if let Some(last) = tampered.last_mut() {
        *last ^= 0xff;
    }
    assert_eq!(
        extractor.extract(&body_of(&tampered)),
        Err(RestError::BadRequest("body decryption failed"))
    );

    let capped = EncryptedBody::new(cipher).with_max_body_bytes(4);
    assert_eq!(
        capped.extract(&body_of(&envelope)),
        Err(RestError::PayloadLimitExceeded)
    );
}

#[test]
fn default_cap_admits_max_plaintext_plus_envelope_overhead() {
    use std::sync::Arc;

    use orion_crypto::{AeadCipher, BODY_ENCRYPTION_REQUEST_AAD, SecretBytes};
    use orion_transport_rest::EncryptedBody;
    use orion_transport_rest::extract::SharedBody;

    let cipher = Arc::new(AeadCipher::new(1, SecretBytes::new([5_u8; 32])));
    let plaintext = vec![b'x'; 1_048_576];
    let envelope = cipher
        .seal_v1(&[4_u8; 24], BODY_ENCRYPTION_REQUEST_AAD, &plaintext)
        .expect("seals");
    let request = HttpRequest::new(HttpMethod::Post, "/big", "", &[], &envelope, 0);
    let opened = EncryptedBody::new(cipher)
        .extract(&SharedBody::from_request(&request))
        .expect("max plaintext under the default envelope cap opens");
    assert_eq!(opened.len(), 1_048_576);
}

#[test]
fn configured_extractor_runs_pipe_without_consumer_newtype() {
    use orion_transport_rest::request_extractor::{Stateless, run_configured_extractor};

    let page = TransformedQueryParam::new("page", parse_int::<String>().with_default(7));
    let limit = TransformedQueryParam::new("limit", parse_int::<String>());
    let session = RequiredCookie::new("session");
    let body_req = request("", br#"{"a":1}"#);

    assert_eq!(run_configured_extractor(&page, &body_req), Ok(7));
    assert_eq!(run_configured_extractor(&limit, &request("limit=3", b"")), Ok(3));
    assert_eq!(
        run_configured_extractor(&limit, &request("limit=1&limit=2", b"")),
        Err(RestError::BadRequest("duplicate query parameter rejected"))
    );
    assert_eq!(
        run_configured_extractor(&limit, &request("limit=abc", b"")),
        Err(RestError::BadRequest("invalid integer parameter"))
    );

    let cookie_req = get_request("", &[(String::from("Cookie"), String::from("session=tok-1"))]);
    assert_eq!(run_configured_extractor(&session, &cookie_req), Ok(String::from("tok-1")));
    assert_eq!(
        run_configured_extractor(&session, &body_req),
        Err(RestError::BadRequest("missing required cookie"))
    );

    let captured = SharedBody::from_request(&body_req);
    assert_eq!(
        run_configured_extractor(&Stateless::<SharedBody>::new(), &body_req),
        Ok(captured.clone())
    );
    assert_eq!(SharedBody::extract(&body_req, &captured), Ok(captured));

    let validated = orion_transport_rest::SchemaValidatedBody::new(&BODY_SCHEMA);
    let _: &dyn orion_transport_rest::ConfiguredExtractor<
        Output = orion_codec::JsonValue,
        Rejection = orion_contracts::DomainError,
    > = &validated;
    assert!(run_configured_extractor(&validated, &request("", br#"{"name":"amy"}"#)).is_ok());
    assert!(run_configured_extractor(&validated, &request("", br#"{"name":" "}"#)).is_err());
}
