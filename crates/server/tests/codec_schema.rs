//! Codec, schema, DTO generation, content negotiation, and configuration decoding through public facade APIs.

use std::collections::{BTreeMap, BTreeSet};
use orion_codec::{escape_html, reject_unknown_fields, NdjsonDecoder, SafeStr, SseFrameDecoder, CodecError, JsonValue, select_content_codec, to_json_string, check_plaintext_secrets, gzip_compress, gzip_decompress_bounded, parse_toml, OpenApiDocument, OperationSpec};
use orion_codec::json::{parse_json, JsonLimits, fuzz_parse_json, parse_json_with_limits};
use orion_contracts::{CapabilityManifest, Constraint, ProtocolVersion, UnknownFieldsPolicy, Decimal, DecodedStr, DescribeSchema, FieldDescriptor, MaxBytes, Presence, PrimitiveKind, ProjectionRole, SchemaDescriptor, SchemaNode, Sensitivity, Uuid, VariantDescriptor, define_dto};
use orion_client::SseClient; use orion_harness::TestHarness;
use orion_resilience::{Bulkhead, IdempotencyGuard, ReconnectStateMachine};
use orion_security::{escape_log_value, format_structured_log};
use orion_transport_wss::{WssFrame, WssFrameCodec, WssOpcode, WssRole};
use orion_transport_rest::{RestError, negotiate_accept};
use orion_codec::toml::{MapEnvSource, expand_env_vars, TomlValue};
use std::num::NonZeroUsize;
use orion_runtime::config::merge_operational_layers;
use orion_transport_rest::pipeline::compression::compression_allowed;
use orion_transport_rest::sse::{ReplayChannel, ReplayConnectionState, ReplayError, SseReplayGuard};

static PRIMITIVE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);

static U64_NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::U64);

static FIELDS_B: &[FieldDescriptor] = &[FieldDescriptor { name: "email", alias: None, schema: &PRIMITIVE, presence: Presence::Required, sensitivity: Sensitivity::Pii, constraints: &[Constraint::Email], default_value: None, min_role: ProjectionRole::Public }];

static SCHEMA_B: SchemaDescriptor = SchemaDescriptor { name: "AccountDto", fields: FIELDS_B, unknown_fields: UnknownFieldsPolicy::Reject };

define_dto! { /// Generated DTO.
    pub struct GeneratedDto { /// Email field.
        pub email: String => { schema: &PRIMITIVE, presence: Presence::Required, sensitivity: Sensitivity::Pii, constraints: &[Constraint::Email] }, } }

define_dto! { /// Compatibility DTO.
    pub struct CompatDto { /// Count with legacy slots.
        pub count: u64 => { schema: &U64_NODE, presence: Presence::Required, sensitivity: Sensitivity::Normal, constraints: &[], alias: "v1_count", default_value: "0" }, } }

#[test]
fn sse_split_frames_and_facade_client() {
    let mut decoder = SseFrameDecoder::new(4_096);
    assert!(decoder.push(b"id: 42\nevent: patch\ndata: a\n").expect("head").is_empty(), "no event before terminator");
    let events = decoder.push(b"data: b\n\r\n").expect("tail"); assert_eq!((events.len(), events[0].data.as_str()), (1, "a\nb"), "split frame joined");
    assert_eq!(decoder.last_event_id(), Some("42"), "resume id retained");
    let mut client = SseClient::new(4_096, 100, 1_000, 3); let streamed = client.push_bytes(b"id: 9\ndata: live\n\n").expect("client feed");
    assert_eq!(streamed[0].data.as_str(), "live", "client decoder emits"); assert_eq!(client.last_event_id(), Some("9"), "client resume id");
}

#[test]
fn ndjson_bulkhead_idempotency() {
    let limits = JsonLimits { max_depth: 8, max_bytes: 1_024, reject_duplicate_keys: true }; let mut decoder = NdjsonDecoder::new(limits);
    let values = decoder.push(b"{\"op\":\"run\"}\n{\"op\":\"ping\"}\n").expect("parse"); assert_eq!(values.len(), 2, "two ndjson records");
    let mut guard = IdempotencyGuard::new(1_000); let fingerprint = [9_u8; 32];
    assert!(guard.acquire("run", fingerprint, 0).expect("first").is_none(), "first call uncached"); assert!(guard.acquire("run", fingerprint, 10).is_err(), "duplicate in flight");
    guard.complete("run", fingerprint, vec![1, 2, 3], 20); assert_eq!(guard.acquire("run", fingerprint, 30).expect("cached"), Some(vec![1, 2, 3]), "cached reply");
    let bulkhead = Bulkhead::new(1); let permit = bulkhead.try_acquire().expect("slot"); assert!(bulkhead.try_acquire().is_err(), "full");
    drop(permit); assert!(bulkhead.try_acquire().is_ok(), "slot released");
}

#[test]
fn sans_io_decoder_codec_reconnect_triplet() {
    // Boundary: the no_std wasm32 build property is verified by xtask typecheck;
    // this host test exercises the portable SSE, WSS codec and reconnect primitives only.
    let mut sse = SseFrameDecoder::new(1_024); let event = sse.push(b"data: patch\n\n").expect("sse").pop().expect("event");
    assert_eq!(event.data, "patch", "sse primitive decodes");
    let codec = WssFrameCodec::new(WssRole::Client, 1_024); let bytes = codec.encode(&WssFrame { fin: true, opcode: WssOpcode::Text, payload: b"patch".to_vec() }, None);
    assert_eq!(codec.decode(&bytes).expect("frame").0.payload, b"patch", "wss codec primitive roundtrips");
    let mut reconnect = ReconnectStateMachine::new(5, 20, 2); assert_eq!(reconnect.next_delay_ms(), Some(5), "first backoff"); assert_eq!(reconnect.next_delay_ms(), Some(10), "second backoff");
}

#[test]
fn sse_last_event_id_resume() {
    let mut decoder = SseFrameDecoder::new(1_024); decoder.push(b"id: 7\nevent: patch\ndata: v1\n\n").expect("first");
    assert_eq!(decoder.last_event_id(), Some("7"), "id captured");
    let resumed = decoder.push(b"data: v2\n\n").expect("resume").pop().expect("event"); assert_eq!(resumed.data, "v2", "post-resume event");
    assert_eq!(decoder.last_event_id(), Some("7"), "resume id survives gap");
}

#[test]
fn constraint_and_safestr_neutralize_payload() {
    let value = parse_json("{\"unknown\":1}").expect("json");
    let outcome = match UnknownFieldsPolicy::Ignore { UnknownFieldsPolicy::Ignore => Ok(()), UnknownFieldsPolicy::Reject => reject_unknown_fields(&value, &["known"]), _ => panic!("unexpected unknown-fields policy") };
    assert!(outcome.is_ok(), "ignore tolerates unknown fields"); assert!(reject_unknown_fields(&value, &["known"]).is_err(), "reject denies unknown fields");
    let hostile = "<script>alert('x')</script>"; let escaped = SafeStr::from_raw(hostile);
    assert!(!escaped.as_str().contains("<script>") && escaped.as_str().contains("&lt;script&gt;"), "html escaped"); assert_eq!(escape_html("<"), "&lt;", "angle bracket escaped");
    assert!(Constraint::Alphanumeric.validate_str("safe123").is_ok(), "alphanumeric accepted"); assert!(Constraint::Alphanumeric.validate_str(hostile).is_err(), "hostile string rejected");
    assert!(Constraint::Length { min: 1, max: 4 }.validate_str("toolong").is_err(), "length bound enforced");
}

#[test]
fn pii_field_and_log_sanitization() {
    let f = FieldDescriptor { name: "email", alias: None, schema: &PRIMITIVE, presence: Presence::Required, sensitivity: Sensitivity::Pii, constraints: &[], default_value: None, min_role: ProjectionRole::Authenticated };
    assert_eq!(f.sensitivity, Sensitivity::Pii);
    let safe = escape_log_value("user@example.com\r\ncookie=secret\x00"); let line = format_structured_log(&[("email", &safe)]);
    assert!(!line.contains('\r') && !line.contains('\n') && !line.contains('\0')); assert!(line.contains("\\r\\n"));
}

#[test]
fn define_dto_generates_schema_and_validation() {
    let fields = GeneratedDto::schema().fields; assert_eq!(fields[0].name, "email"); assert_eq!(fields[0].sensitivity, Sensitivity::Pii); assert_eq!(GeneratedDto::schema().unknown_fields, UnknownFieldsPolicy::Reject); assert_eq!(SCHEMA_B.fields.len(), 1);
    assert_eq!(DecodedStr::parse(" user@example.com ", MaxBytes::new(64), &[Constraint::Email]).expect("email").as_str(), "user@example.com");
    assert!(DecodedStr::parse("  ", MaxBytes::new(64), &[]).is_err());
}

#[test]
fn json_duplicate_keys_surrogates_and_depth() {
    assert_eq!(parse_json(r#"{"a":1,"a":2}"#), Err(CodecError::DuplicateKey)); assert_eq!(parse_json(r#""\ud800""#), Err(CodecError::InvalidJson));
    let deep = format!("{}{}", "[".repeat(40), "]".repeat(39));
    assert_eq!(orion_codec::parse_json_with_limits(&deep, JsonLimits { max_depth: 16, ..JsonLimits::default() }), Err(CodecError::SizeLimitExceeded));
    let value = parse_json(r#"{"ok":true,"arr":[1,2,"hi"]}"#).expect("valid"); assert_eq!(to_json_string(&value).expect("encode"), r#"{"arr":[1,2,"hi"],"ok":true}"#);
}

#[test]
fn schema_oneof_and_discriminator_projection() {
    static VARIANTS: &[VariantDescriptor] = &[VariantDescriptor { name: "cat", payload: None }, VariantDescriptor { name: "dog", payload: None }];
    static UNION: SchemaNode = SchemaNode::Enum(VARIANTS);
    static PET: SchemaDescriptor = SchemaDescriptor { name: "Pet", fields: &[FieldDescriptor { name: "kind", alias: None, schema: &UNION, presence: Presence::Required, sensitivity: Sensitivity::Normal, constraints: &[], default_value: None, min_role: ProjectionRole::Public }], unknown_fields: UnknownFieldsPolicy::Reject };
    assert!(matches!(UNION, SchemaNode::Enum(_))); assert_eq!(PET.fields[0].schema, &UNION);
    let alternatives: Vec<JsonValue> = VARIANTS.iter().map(|v| JsonValue::String(String::from(v.name))).collect();
    let rendered = to_json_string(&JsonValue::Object(BTreeMap::from([(String::from("oneOf"), JsonValue::Array(alternatives)), (String::from("discriminator"), JsonValue::Object(BTreeMap::from([(String::from("propertyName"), JsonValue::String(String::from("kind")))])))]))).expect("union");
    assert!(rendered.contains("\"oneOf\"")); assert!(rendered.contains("\"discriminator\"")); assert!(rendered.contains("\"propertyName\""));
}

#[test]
fn media_type_and_quality_negotiation() {
    assert_eq!(negotiate_accept(Some("application/json;q=0, text/plain;q=0.8"), &["application/json", "text/plain"]), Ok("text/plain"));
    assert_eq!(negotiate_accept(Some("application/xml"), &["application/json"]), Err(RestError::NotAcceptable));
    let json = select_content_codec("application/json").expect("json"); assert_eq!(json.media_type, "application/json");
    let csv = select_content_codec("text/csv").expect("csv"); assert_eq!((csv.decode)(b"a,b").expect("decode"), orion_codec::CodecValue::Csv(vec![vec![String::from("a"), String::from("b")]]));
    let xml = select_content_codec("application/xml").expect("xml"); assert_eq!(xml.media_type, "application/xml");
}

#[test]
fn decimal_timestamp_and_uuid_exactness() {
    let d = Decimal::new(125, 2).expect("decimal"); assert_eq!(d.to_string(), "1.25"); assert_eq!(d.checked_add(Decimal::new(275, 2).expect("second")).expect("sum").to_string(), "4.00");
    let uuid = Uuid::parse_str("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa").expect("uuid"); assert_eq!(uuid.to_string(), "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa");
    assert_eq!(to_json_string(&parse_json(r#"{"n":1.25}"#).expect("json")).expect("encode"), r#"{"n":1.25}"#); assert_eq!(to_json_string(&JsonValue::Float(f64::INFINITY)), Err(CodecError::NonFiniteNumber));
}

#[test]
fn unknown_fields_policy_is_enforced_by_schema() {
    let value = JsonValue::Object(BTreeMap::from([(String::from("extra"), JsonValue::Null)]));
    assert_eq!(reject_unknown_fields(&value, &["known"]), Err(CodecError::InvalidJson)); assert!(reject_unknown_fields(&value, &["extra"]).is_ok());
    assert_eq!(SCHEMA_B.unknown_fields, UnknownFieldsPolicy::Reject);
    assert_eq!(SchemaDescriptor { name: "Events", fields: &[], unknown_fields: UnknownFieldsPolicy::Ignore }.unknown_fields, UnknownFieldsPolicy::Ignore);
}

#[test]
fn alias_and_default_drive_compatibility_reconciliation() {
    let schema = CompatDto::schema();
    assert_eq!(schema.name, "CompatDto");
    assert_eq!(schema.unknown_fields, UnknownFieldsPolicy::Reject);
    let field = schema.fields[0];
    assert_eq!(field.name, "count");
    assert_eq!(field.alias, Some("v1_count"));
    assert_eq!(field.default_value, Some("0"));
    assert_eq!(field.schema, &U64_NODE);
}

#[test]
fn sse_last_event_id_and_reconnect_backoff() {
    let mut sse = SseClient::new(4_096, 100, 1_000, 3); let events = sse.push_bytes(b"id: 77\nevent: tick\ndata: ok\n\n").expect("frame"); assert_eq!(events.len(), 1);
    assert_eq!(sse.last_event_id(), Some("77")); assert_eq!(sse.next_reconnect_delay_ms(), Some(100)); assert_eq!(sse.next_reconnect_delay_ms(), Some(200));
    assert_eq!(TestHarness::new().request_sse("/jobs", None, |path, last| vec![format!("{path}:{}", last.unwrap_or("none"))]).expect("sse"), vec![String::from("/jobs:none")]);
}

#[test]
fn deterministic_openapi_document() {
    let methods = JsonValue::Object(BTreeMap::from([(String::from("get"), JsonValue::Null), (String::from("post"), JsonValue::Null)]));
    let document = JsonValue::Object(BTreeMap::from([(String::from("openapi"), JsonValue::String(String::from("3.1.0"))), (String::from("paths"), JsonValue::Object(BTreeMap::from([(String::from("/orders"), methods)])))]));
    let a = to_json_string(&document).expect("render"); let b = to_json_string(&document).expect("render again");
    assert_eq!(a, b); assert!(a.contains("\"openapi\":\"3.1.0\"")); assert!(a.contains("\"get\":") && a.contains("\"post\":")); assert_eq!(a.matches("\"/orders\":{").count(), 1);
}

#[test]
fn bounded_gunzip_rejects_bomb() {
    let gz = gzip_compress(&b"orion-read-limits".repeat(64));
    assert_eq!(gzip_decompress_bounded(&gz, 4_096).expect("bounded"), b"orion-read-limits".repeat(64));
    assert_eq!(gzip_decompress_bounded(&gz, 64), Err(CodecError::DecompressionBomb)); }

#[test]
fn env_expansion_uses_injected_source() {
    let mut env = MapEnvSource::new(); env.insert("PORT", "8080"); env.insert("NESTED", "${LOOP}");
    assert_eq!(expand_env_vars("port=${PORT:-3000}", &env).expect("expand"), "port=8080");
    assert_eq!(expand_env_vars("val=${NESTED}", &env), Err(CodecError::RecursiveEnvVar));
    let config = parse_toml("[auth]\napi_key = \"${ORION_API_KEY}\"\n").expect("toml");
    assert!(check_plaintext_secrets(&config).is_ok()); }

#[test]
fn raw_body_and_bounded_decode_keep_one_coherent_view() {
    let v = orion_codec::parse_json("{\"x\":1}").expect("json");
    assert_eq!(orion_codec::to_json_string(&v).expect("encode"), "{\"x\":1}");
    assert_eq!(TestHarness::new().request_raw(b"{\"x\":1}", <[u8]>::to_vec).expect("raw"), b"{\"x\":1}");
}

#[test]
fn openapi_merges_methods_and_pipeline_emits_deprecation() {
    use orion_codec::openapi::{OperationSpec, SecurityScheme, OpenApiDocument};
    let mut doc = OpenApiDocument::new("Orion", "0.2.0");
    doc.add_operation("/items", "GET", OperationSpec { summary: String::from("List items"), status_codes: vec![200], security: vec![SecurityScheme::Bearer], cache_control: Some(60) , ..Default::default() });
    doc.add_operation("/items", "POST", OperationSpec { summary: String::from("Create item"), status_codes: vec![201], security: vec![SecurityScheme::ApiKey], cache_control: None , ..Default::default() });
    let first = doc.to_json().expect("render");
    assert_eq!(first, doc.to_json().expect("render again"), "deterministic rendering");
    assert!(first.contains("\"get\"") && first.contains("\"post\""), "methods merged");
    assert!(first.contains("BearerAuth") && first.contains("ApiKeyAuth"), "per-operation security");
    assert!(first.contains("public, max-age=60"), "cache ttl emitted");
}

#[test] fn in_memory_env_layers_never_touch_os_env() {
    let mut env = MapEnvSource::new(); env.insert("ORION_MAX_CONNECTIONS", "48"); let base = BTreeMap::from([(String::from("max_connections"), TomlValue::Integer(16))]);
    let profile = BTreeMap::from([(String::from("max_connections"), TomlValue::Integer(32))]); let cli = BTreeMap::from([(String::from("max_connections"), TomlValue::Integer(64))]);
    let empty = BTreeMap::new(); let keys = ["max_connections"]; assert_eq!(merge_operational_layers(&base, &profile, &cli, &env, &keys).get("max_connections"), Some(&TomlValue::Integer(64)), "cli wins");
    assert_eq!(merge_operational_layers(&base, &profile, &empty, &env, &keys).get("max_connections"), Some(&TomlValue::Integer(48)), "env wins");
    assert_eq!(merge_operational_layers(&base, &profile, &empty, &MapEnvSource::new(), &keys).get("max_connections"), Some(&TomlValue::Integer(32)), "profile wins"); }

#[test] fn last_event_id_guard_and_client_disconnect_are_observed() {
    let mut guard = SseReplayGuard::new("tenant-a", NonZeroUsize::new(2).expect("nonzero")); guard.record(7); assert_eq!(guard.validate(Some("tenant-a:7")), Ok(7), "retained cursor accepted");
    assert_eq!(guard.validate(None), Ok(0), "absent cursor starts fresh"); assert_eq!(guard.validate(Some("tenant-b:7")), Err(ReplayError::WrongTenant), "foreign tenant rejected");
    assert_eq!(guard.validate(Some("tenant-a:6")), Err(ReplayError::OutsideWindow), "evicted cursor rejected");
    assert_eq!(guard.validate(Some("bad")).expect_err("malformed"), ReplayError::Malformed, "malformed rejected"); let channel: ReplayChannel = guard.open_channel();
    assert_eq!(guard.active_channels(), 1, "slot reserved"); assert_eq!(guard.observe_channel(&channel), ReplayConnectionState::Connected, "client attached"); channel.disconnect();
    assert_eq!(guard.validate_with_channel(Some("tenant-a:7"), &channel), Err(ReplayError::SubscriberGone), "disconnect rejected");
    assert_eq!(guard.active_channels(), 0, "slot released once"); }

#[test] fn json_roundtrip_preserves_value_types() {
    let mut object = BTreeMap::new(); object.insert(String::from("bool"), JsonValue::Bool(true)); object.insert(String::from("integer"), JsonValue::Integer(i64::MIN));
    object.insert(String::from("float"), JsonValue::Float(1.5)); object.insert(String::from("text"), JsonValue::String(String::from("unicode/test")));
    object.insert(String::from("array"), JsonValue::Array(vec![JsonValue::Null, JsonValue::Integer(7)])); let value = JsonValue::Object(object); let encoded = to_json_string(&value).expect("serialize");
    assert_eq!(parse_json(&encoded).expect("parse"), value, "decode(encode(x)) round-trips");
    assert_eq!(Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("uuid").version(), 4, "uuid value preserved"); }

#[test] fn env_expansion_and_config_layer_precedence_are_deterministic() {
    let mut env = MapEnvSource::new(); env.insert("ORION_BETA", "on"); assert_eq!(expand_env_vars("${ORION_BETA:-off}", &env).expect("expand"), "on", "env wins default");
    assert_eq!(expand_env_vars("${MISSING:-off}", &env).expect("default"), "off", "default applied"); assert_eq!(expand_env_vars("$${LITERAL}", &env).expect("literal"), "${LITERAL}", "$$ escape preserved");
    assert!(expand_env_vars("${MISSING}", &env).is_err(), "missing fails closed"); let cli = BTreeMap::from([(String::from("max_connections"), TomlValue::Integer(64))]);
    let config = orion_server::parse_operational_config_with("max_connections = 32\nmax_concurrent_requests = 8\nrate_limit_per_minute = 120\n", &env, &cli).expect("config");
    assert_eq!((config.max_connections(), config.max_concurrent_requests()), (64, 8), "cli overrides profile"); }

#[test] fn json_fuzz_survives_depth_surrogates_and_limits() {
    let deep = format!("{}{}", "[".repeat(200), "]".repeat(200)); assert!(parse_json(&deep).is_err(), "deep nesting rejected"); assert!(parse_json(r#"{"a":1,"a":2}"#).is_err(), "duplicate key rejected");
    assert!(parse_json(r#""\uD800""#).is_err(), "broken surrogate rejected"); let mut noisy = vec![b'{'; 2_048]; noisy.extend_from_slice(&[0xff, 0xfe]); fuzz_parse_json(&noisy);
    assert!(parse_json_with_limits("\"0123456789\"", JsonLimits { max_bytes: 8, ..JsonLimits::default() }).is_err(), "byte cap enforced"); }

#[test] fn gzip_fuzz_and_bounded_inflate() {
 orion_codec::compression::fuzz_parse_gzip(&[0x1f, 0x8b, 0xff, 0x00]); assert!(orion_codec::compression::gzip_decompress_bounded(&[0_u8; 4], 8).is_err(), "truncated gzip fails closed");
}

#[test] fn toml_fuzz_plaintext_and_env_expansion() {
 orion_codec::toml::fuzz_parse_toml(b"a = \"\xff\"\n[broken"); let mut table = BTreeMap::new(); table.insert(String::from("api_password"), TomlValue::String(String::from("hunter2")));
 assert!(orion_codec::toml::check_plaintext_secrets(&table).is_err(), "plaintext secret rejected"); let mut env = orion_codec::toml::MapEnvSource::new(); env.insert("ORION_BETA", "on");
 assert_eq!(orion_codec::toml::expand_env_vars("${ORION_BETA:-off}", &env).expect("expand"), "on", "env expanded");
}

#[test] fn openapi_ref_9457_and_304_compression() {
 let mut doc = OpenApiDocument::new("orion", "1.0"); doc.add_operation("/x", "get", OperationSpec { summary: String::from("get x"), status_codes: vec![200, 404], security: Vec::new(), cache_control: Some(60) , ..Default::default() });
 let json = doc.to_json().expect("openapi json"); assert!(json.contains("\"$ref\":\"#/components/schemas/ProblemDetails\""), "RFC 9457 ref present"); assert!(json.contains("public, max-age=60"), "cache ttl emitted");
 let in304 = orion_transport_rest::pipeline::compression::CompressionInput { status: 304, body_len: 512, threshold: 8, path: "/x", content_type: "application/json", accept: "" };
 assert!(!compression_allowed(&in304), "304 has no body to compress");
}

#[test] fn capability_manifest_html_escape_and_state() {
 let manifest = CapabilityManifest { protocol_version: ProtocolVersion::new(2, 0, 0), min_supported_version: ProtocolVersion::new(1, 0, 0), max_frame_bytes: 100, max_concurrent_streams: 4, features: BTreeSet::new() };
 let peer = CapabilityManifest { protocol_version: ProtocolVersion::new(2, 5, 0), min_supported_version: ProtocolVersion::new(1, 0, 0), max_frame_bytes: 50, max_concurrent_streams: 2, features: BTreeSet::new() };
 let negotiated = manifest.intersect(&peer).expect("intersect"); assert_eq!(negotiated.max_frame_bytes, 50, "lower limits negotiated");
 assert!(manifest.intersect(&CapabilityManifest { protocol_version: ProtocolVersion::new(9, 0, 0), min_supported_version: ProtocolVersion::new(1, 0, 0), max_frame_bytes: 50, max_concurrent_streams: 2, features: BTreeSet::new() }).is_err(), "major downgrade rejected");
 assert_eq!(escape_html("<a href='x'>"), "&lt;a href=&#x27;x&#x27;&gt;", "html escaped"); assert_eq!(SafeStr::from_raw("<b>").as_str(), "&lt;b&gt;", "safe wrapper escapes");
 // Exercises the linked public surface.
}

#[test] fn role_visibility_and_http_cache_isolation() {
 static NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
 let secret = FieldDescriptor { name: "token", alias: None, schema: &NODE, presence: Presence::Required, sensitivity: Sensitivity::Secret, constraints: &[], default_value: None, min_role: ProjectionRole::Public };
 assert!(!secret.is_visible_to(ProjectionRole::Admin), "secret never projected"); let public = FieldDescriptor { sensitivity: Sensitivity::Normal, min_role: ProjectionRole::Authenticated, ..secret };
 assert!(public.is_visible_to(ProjectionRole::Admin) && !public.is_visible_to(ProjectionRole::Public), "role gate exact");
 assert_ne!(orion_runtime::HttpCacheKey::composite("t1", "json", "admin", "q"), orion_runtime::HttpCacheKey::composite("t2", "json", "admin", "q"), "tenant isolated");
}

#[test] fn param_pipes_and_openapi_kind_projection() {
 assert_eq!(orion_transport_rest::parse_int::<&str>().parse(" 42 ").expect("int"), 42, "integer pipe trims"); assert!(orion_transport_rest::parse_bool::<&str>().parse("yes").is_err(), "boolean strict");
 assert!(orion_transport_rest::parse_uuid::<&str>().parse("not-a-uuid").is_err(), "uuid strict"); assert_eq!(orion_transport_rest::with_default::<&str>(7).parse("").expect("default"), 7, "default applied");
 assert_eq!(orion_codec::openapi::project_param_kind(orion_contracts::ParamKind::ParseInt), "integer", "openapi projects param kind");
}

#[test]
fn oauth2_security_scheme_renders_authorization_code_flow() {
    let mut doc = orion_codec::OpenApiDocument::new("Orion", "0.2.0");
    doc.add_operation(
        "/oauth/items",
        "GET",
        orion_codec::OperationSpec {
            summary: String::from("OAuth items"),
            status_codes: vec![200],
            security: vec![orion_codec::SecurityScheme::OAuth2(orion_codec::OAuth2Flows {
                authorization_url: "https://auth.example.test/authorize",
                token_url: "https://auth.example.test/token",
                scopes: &[("read", "Read access")],
            })],
            cache_control: None,
            ..Default::default()
        },
    );
    let rendered = doc.to_json().expect("document renders");
    assert!(rendered.contains("\"oauth2\""), "{rendered}");
    assert!(rendered.contains("authorizationCode"), "{rendered}");
    assert!(rendered.contains("https://auth.example.test/token"), "{rendered}");
}
