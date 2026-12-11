//! Schema-driven validation: nested recursion, constraints, text maps.

use orion_codec::json::parse_json;
use orion_codec::{parse_pairs_strict, validate_json, validate_str_map};
use orion_contracts::{
    Constraint, FieldDescriptor, Presence, PrimitiveKind, ProjectionRole, SchemaDescriptor,
    SchemaNode, Sensitivity, UnknownFieldsPolicy, VariantDescriptor,
};


static STR: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
static I64: SchemaNode = SchemaNode::Primitive(PrimitiveKind::I64);

static PROFILE_FIELDS: &[FieldDescriptor] = &[
    FieldDescriptor {
        name: "bio",
        alias: None,
        schema: &STR,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[Constraint::Length { min: 1, max: 10 }],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
    FieldDescriptor {
        name: "age",
        alias: None,
        schema: &I64,
        presence: Presence::Optional,
        sensitivity: Sensitivity::Normal,
        constraints: &[Constraint::RangeI64 { min: 0, max: 150 }],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
];
static PROFILE: SchemaDescriptor = SchemaDescriptor {
    name: "Profile",
    unknown_fields: UnknownFieldsPolicy::Reject,
    fields: PROFILE_FIELDS,
};
static PROFILE_NODE: SchemaNode = SchemaNode::Object(&PROFILE);
static TAGS_NODE: SchemaNode = SchemaNode::Sequence(&STR);
static STATE_VARIANTS: &[VariantDescriptor] = &[
    VariantDescriptor { name: "Active", payload: Some(&PROFILE_NODE) },
    VariantDescriptor { name: "Banned", payload: None },
];
static STATE_NODE: SchemaNode = SchemaNode::Enum(STATE_VARIANTS);

static USER_FIELDS: &[FieldDescriptor] = &[
    FieldDescriptor {
        name: "name",
        alias: None,
        schema: &STR,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[Constraint::NonBlank],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
    FieldDescriptor {
        name: "profile",
        alias: None,
        schema: &PROFILE_NODE,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[Constraint::Nested],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
    FieldDescriptor {
        name: "tags",
        alias: None,
        schema: &TAGS_NODE,
        presence: Presence::Optional,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
    FieldDescriptor {
        name: "state",
        alias: None,
        schema: &STATE_NODE,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
];
static USER: SchemaDescriptor = SchemaDescriptor {
    name: "User",
    unknown_fields: UnknownFieldsPolicy::Reject,
    fields: USER_FIELDS,
};

fn json(text: &str) -> orion_codec::JsonValue {
    parse_json(text).expect("valid json")
}

static FLAT_FIELDS: &[FieldDescriptor] = &[FieldDescriptor {
    name: "age",
    alias: None,
    schema: &I64,
    presence: Presence::Required,
    sensitivity: Sensitivity::Normal,
    constraints: &[Constraint::RangeI64 { min: 0, max: 150 }],
    default_value: None,
    min_role: ProjectionRole::Public,
}];
static FLAT: SchemaDescriptor = SchemaDescriptor {
    name: "Flat",
    unknown_fields: UnknownFieldsPolicy::Reject,
    fields: FLAT_FIELDS,
};

#[test]
fn valid_nested_document_passes() {
    let value = json(
        r#"{"name":"amy","profile":{"bio":"hi","age":30},"tags":["a"],"state":{"Active":{"bio":"yo"}}}"#,
    );
    validate_json(&value, &USER).expect("valid nested document");
}

#[test]
fn nested_constraint_failure_reports_inner_path() {
    let value = json(r#"{"name":"amy","profile":{"bio":"this-is-way-too-long","age":30},"state":"Banned"}"#);
    let err = validate_json(&value, &USER).expect_err("inner length fails");
    assert_eq!(err.code(), "CONSTRAINT_LENGTH");
    assert!(err.message().contains("$.profile.bio"), "path carries nesting: {}", err.message());
    assert_eq!(err.kind().http_status(), 422);
}

#[test]
fn missing_required_and_unknown_fields_reject() {
    let missing = json(r#"{"profile":{"bio":"hi"},"state":"Banned"}"#);
    let err = validate_json(&missing, &USER).expect_err("missing name");
    assert_eq!(err.code(), "VALIDATION_REQUIRED");

    let unknown = json(r#"{"name":"amy","profile":{"bio":"hi"},"state":"Banned","extra":1}"#);
    let err = validate_json(&unknown, &USER).expect_err("unknown field");
    assert_eq!(err.code(), "VALIDATION_UNKNOWN_FIELD");
}

#[test]
fn type_mismatches_and_ranges_reject() {
    let wrong_type = json(r#"{"name":42,"profile":{"bio":"hi"},"state":"Banned"}"#);
    let err = validate_json(&wrong_type, &USER).expect_err("name must be string");
    assert_eq!(err.code(), "VALIDATION_TYPE");

    let out_of_range = json(r#"{"name":"amy","profile":{"bio":"hi","age":999},"state":"Banned"}"#);
    let err = validate_json(&out_of_range, &USER).expect_err("age out of range");
    assert_eq!(err.code(), "CONSTRAINT_RANGE_I64");
    assert!(err.message().contains("$.profile.age"), "range path: {}", err.message());

    let bad_variant = json(r#"{"name":"amy","profile":{"bio":"hi"},"state":{"Nope":{}}}"#);
    let err = validate_json(&bad_variant, &USER).expect_err("unknown variant");
    assert_eq!(err.code(), "VALIDATION_ENUM");
}

#[test]
fn string_maps_validate_ranges_and_reject_nested() {
    validate_str_map([("name", "amy"), ("state", "Banned")], &USER)
        .expect_err("profile is required in the map too");

    validate_str_map([("age", "30")], &FLAT).expect("text range passes");
    let err = validate_str_map([("age", "999")], &FLAT).expect_err("text range fails");
    assert_eq!(err.code(), "CONSTRAINT_RANGE_I64");
    let err = validate_str_map([("age", "abc")], &FLAT).expect_err("non-integer text fails");
    assert_eq!(err.code(), "CONSTRAINT_RANGE_I64");

    let nested = validate_str_map([("name", "amy"), ("profile", "x"), ("state", "Banned")], &USER)
        .expect_err("nested schema in text map rejects");
    assert_eq!(nested.code(), "VALIDATION_TYPE");
}

#[test]
fn present_null_skips_constraints_only_for_option_patch() {
    static OPT_STR: SchemaNode = SchemaNode::Option(&STR);
    static NULLABLE_FIELDS: &[FieldDescriptor] = &[
        FieldDescriptor {
            name: "bio",
            alias: None,
            schema: &OPT_STR,
            presence: Presence::Optional,
            sensitivity: Sensitivity::Normal,
            constraints: &[Constraint::Length { min: 1, max: 10 }],
            default_value: None,
            min_role: ProjectionRole::Public,
        },
    ];
    static NULLABLE: SchemaDescriptor = SchemaDescriptor {
        name: "Nullable",
        unknown_fields: UnknownFieldsPolicy::Reject,
        fields: NULLABLE_FIELDS,
    };

    let null_bio = json(r#"{"bio":null}"#);
    validate_json(&null_bio, &NULLABLE).expect("present null on Option skips constraints");

    let long_bio = json(r#"{"bio":"this-is-way-too-long"}"#);
    let err = validate_json(&long_bio, &NULLABLE).expect_err("present value still constrained");
    assert_eq!(err.code(), "CONSTRAINT_LENGTH");

    // Required (non-Option) present-null still rejects through constraints.
    let required_null = json(r#"{"name":null,"profile":{"bio":"hi"},"state":"Banned"}"#);
    let err = validate_json(&required_null, &USER).expect_err("required null rejects");
    assert_eq!(err.code(), "VALIDATION_TYPE");
}

#[test]
fn strict_pairs_decode_reject_duplicates_and_bad_escapes() {
    let decoded = parse_pairs_strict("%61=1&b=x+y").expect("decoded pairs");
    assert_eq!(
        decoded,
        vec![(String::from("a"), String::from("1")), (String::from("b"), String::from("x y"))]
    );
    let duplicate = parse_pairs_strict("%61=1&a=2").expect_err("duplicate after decode");
    assert_eq!(duplicate.code(), "VALIDATION_DUPLICATE_PARAM");
    let malformed = parse_pairs_strict("a=%2").expect_err("malformed escape");
    assert_eq!(malformed.code(), "VALIDATION_ENCODING");
}
