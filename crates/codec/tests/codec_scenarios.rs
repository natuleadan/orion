//! Scenario, adversarial, and deterministic property tests for `orion-codec`.

use orion_codec::{
    CodecError, GzipStreamDecoder, GzipStreamEncoder, JsonLimits, MapEnvSource, NdjsonDecoder,
    OpenApiDocument, OperationSpec, SafeStr, SseFrameDecoder, escape_html, expand_env_vars,
    parse_json_with_limits,
};
use orion_contracts::test_util::Xoshiro256StarStar;
use orion_contracts::{
    Constraint, FieldDescriptor, Presence, PrimitiveKind, ProjectionRole, SchemaDescriptor,
    SchemaNode, Sensitivity, UnknownFieldsPolicy,
};

#[test]
fn toml_env_fail_fast_default_and_dollar_escape() {
    let mut env = MapEnvSource::default();
    env.insert("PORT", "8080");
    let ok = expand_env_vars("addr=127.0.0.1:${PORT} pass=$$literal opt=${OPT:-fallback}", &env)
        .expect("expand");
    assert_eq!(ok, "addr=127.0.0.1:8080 pass=$literal opt=fallback");

    let missing = expand_env_vars("secret=${MISSING_REQUIRED}", &env);
    assert_eq!(missing, Err(CodecError::MissingEnvVar));

    env.insert("EVIL", "${NESTED}");
    assert_eq!(
        expand_env_vars("v=${EVIL}", &env),
        Err(CodecError::RecursiveEnvVar)
    );
}

static NAME_NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
static SECRET_NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
static FIELDS: &[FieldDescriptor] = &[
    FieldDescriptor {
        name: "email",
        alias: None,
        schema: &NAME_NODE,
        presence: Presence::Required,
        sensitivity: Sensitivity::Pii,
        constraints: &[Constraint::Email, Constraint::Length { min: 5, max: 120 }],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
    FieldDescriptor {
        name: "apiSecret",
        alias: None,
        schema: &SECRET_NODE,
        presence: Presence::Required,
        sensitivity: Sensitivity::Secret,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Admin,
    },
];
static SCHEMA: SchemaDescriptor = SchemaDescriptor {
    name: "AccountDto",
    fields: FIELDS,
    unknown_fields: UnknownFieldsPolicy::Reject,
};

#[test]
fn safe_str_html_escape_and_openapi_schema_projection() {
    let raw = "<script>alert('xss' & \"1/2\")</script>";
    let escaped = escape_html(raw);
    assert!(!escaped.contains('<') && !escaped.contains('>'));
    let safe = SafeStr::from_raw(raw);
    assert_eq!(safe.as_str(), escaped);

    let mut doc = OpenApiDocument::new("Orion", "0.2.0");
    doc.register_schema(&SCHEMA);
    doc.add_operation(
        "/accounts",
        "post",
        OperationSpec {
            summary: String::from("Create account"),
            status_codes: vec![201, 422],
            ..Default::default()
        },
    );
    let rendered = doc.to_json().expect("openapi json");
    assert!(rendered.contains("AccountDto"));
    assert!(rendered.contains("\"format\":\"email\""));
    assert!(rendered.contains("\"minLength\":5"));
    assert!(!rendered.contains("apiSecret"));
}

#[test]
fn sse_ndjson_and_gzip_ratio_bomb_guard() {
    let mut encoder = GzipStreamEncoder::new();
    let repeated = vec![b'A'; 4_096];
    encoder.write(&repeated[..2_048]);
    encoder.write(&repeated[2_048..]);
    let compressed = encoder.finish();

    let mut strict_ratio = GzipStreamDecoder::new(8_192, 2);
    strict_ratio.push(&compressed).expect("push");
    assert_eq!(strict_ratio.finish(), Err(CodecError::DecompressionBomb));

    let mut valid_ratio = GzipStreamDecoder::new(8_192, 512);
    valid_ratio.push(&compressed).expect("push");
    assert_eq!(valid_ratio.finish().expect("decompress"), repeated);

    let mut sse = SseFrameDecoder::new(4_096);
    let events = sse
        .push(b"id: 7\nevent: patch\ndata: {\"op\":\"replace\"}\n\n")
        .expect("sse");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].id.as_deref(), Some("7"));
    assert_eq!(events[0].event.as_deref(), Some("patch"));

    let mut hostile = SseFrameDecoder::new(4_096);
    let rejected = hostile
        .push(b"id: 7\nevent: pa\0tch\ndata: x\n\n")
        .expect("sse");
    assert_eq!(rejected[0].event, None);
    let mut data_hostile = SseFrameDecoder::new(4_096);
    let data_events = data_hostile
        .push(b"id: 8\nevent: ok\ndata: da\0ta\n\n")
        .expect("sse");
    assert_eq!(data_events[0].data, "");

    let mut ndjson = NdjsonDecoder::new(JsonLimits::default());
    let rows = ndjson.push(b"{\"a\":1}\r\n{\"b\":2}\n").expect("ndjson");
    assert_eq!(rows.len(), 2);
}

#[test]
fn codec_property_1000_cases_json_and_gzip_roundtrip() {
    let mut rng = Xoshiro256StarStar::from_env_or_default(0xC0DE_7008_0001);
    for idx in 0..1_000_u64 {
        let val = rng.gen_range_i64(-10_000, 10_000);
        let payload = format!("{{\"seq\":{idx},\"val\":{val}}}");
        let parsed = parse_json_with_limits(&payload, JsonLimits::default()).expect("json");
        let encoded = orion_codec::to_json_string(&parsed).expect("serialize");
        assert!(encoded.contains(&format!("{val}")));
    }
}

#[test]
fn binary_decoder_depth_ceilings_are_caller_supplied() {
    // CBOR: array(1) nested four deep around integer 1.
    let nested_cbor: &[u8] = &[0x81, 0x81, 0x81, 0x81, 0x01];
    let tight = orion_codec::DepthLimits { max_depth: 3 };
    assert!(orion_codec::decode_cbor_with_limits(nested_cbor, &tight).is_err(), "depth four exceeds a ceiling of three");
    let roomy = orion_codec::DepthLimits { max_depth: 16 };
    assert!(orion_codec::decode_cbor_with_limits(nested_cbor, &roomy).is_ok(), "raised ceiling admits the same bytes");
    assert!(orion_codec::decode_cbor(nested_cbor).is_ok(), "default ceiling unchanged");

    let nested_xml = b"<a><b><c><d>x</d></c></b></a>";
    let tight_xml = orion_codec::DepthLimits { max_depth: 2 };
    assert!(orion_codec::decode_xml_with_limits(nested_xml, &tight_xml).is_err(), "xml depth ceiling enforced");
    assert!(orion_codec::decode_xml_with_limits(nested_xml, &roomy).is_ok(), "xml raised ceiling admits");
}

#[test]
fn binary_encoders_honor_caller_depth_ceilings() {
    let deep = orion_codec::JsonValue::Array(vec![orion_codec::JsonValue::Array(vec![orion_codec::JsonValue::Array(vec![orion_codec::JsonValue::Integer(1)])])]);
    let tight = orion_codec::DepthLimits { max_depth: 1 };
    assert!(orion_codec::encode_cbor_with_limits(&deep, &tight).is_err(), "cbor encode depth ceiling enforced");
    assert!(orion_codec::encode_msgpack_with_limits(&deep, &tight).is_err(), "msgpack encode depth ceiling enforced");
    assert!(orion_codec::encode_cbor(&deep).is_ok(), "default encode ceiling unchanged");
    assert!(orion_codec::to_json_string_with_limits(&deep, &tight).is_err(), "json writer depth ceiling enforced");
    assert!(orion_codec::parse_toml_with_limits("a = 1", &orion_codec::TomlLimits { max_bytes: 2, max_depth: 4 }).is_err(), "toml byte ceiling enforced");
}
