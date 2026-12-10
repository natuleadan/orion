//! Role-based projection of serialized output values by schema.

use std::collections::BTreeMap;

use orion_codec::json::JsonValue;
use orion_codec::projection::{project_for_context, project_for_role};
use orion_contracts::{
    CallContext, CancellationToken, CorrelationId, FieldDescriptor, Presence, PrimitiveKind,
    ProjectionRole, ReadConsistency, SchemaDescriptor, SchemaNode, Sensitivity, TenantScope,
    UnknownFieldsPolicy, Uuid,
};

static STR: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);

static PROFILE_FIELDS: &[FieldDescriptor] = &[
    FieldDescriptor {
        name: "bio",
        alias: None,
        schema: &STR,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
    FieldDescriptor {
        name: "gov_id",
        alias: None,
        schema: &STR,
        presence: Presence::Required,
        sensitivity: Sensitivity::Pii,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Admin,
    },
];
static PROFILE: SchemaDescriptor =
    SchemaDescriptor { name: "Profile", unknown_fields: UnknownFieldsPolicy::Reject, fields: PROFILE_FIELDS };
static PROFILE_NODE: SchemaNode = SchemaNode::Object(&PROFILE);

static SESSION_FIELDS: &[FieldDescriptor] = &[
    FieldDescriptor {
        name: "token",
        alias: None,
        schema: &STR,
        presence: Presence::Required,
        sensitivity: Sensitivity::Secret,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Admin,
    },
    FieldDescriptor {
        name: "ua",
        alias: None,
        schema: &STR,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
];
static SESSION: SchemaDescriptor =
    SchemaDescriptor { name: "Session", unknown_fields: UnknownFieldsPolicy::Reject, fields: SESSION_FIELDS };
static SESSION_NODE: SchemaNode = SchemaNode::Object(&SESSION);
static SESSIONS_NODE: SchemaNode = SchemaNode::Sequence(&SESSION_NODE);

static USER_FIELDS: &[FieldDescriptor] = &[
    FieldDescriptor {
        name: "name",
        alias: None,
        schema: &STR,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
    FieldDescriptor {
        name: "handle",
        alias: Some("v1_handle"),
        schema: &STR,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
    FieldDescriptor {
        name: "email",
        alias: None,
        schema: &STR,
        presence: Presence::Required,
        sensitivity: Sensitivity::Pii,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Authenticated,
    },
    FieldDescriptor {
        name: "password_hash",
        alias: None,
        schema: &STR,
        presence: Presence::Required,
        sensitivity: Sensitivity::Secret,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Admin,
    },
    FieldDescriptor {
        name: "internal_note",
        alias: None,
        schema: &STR,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Operator,
    },
    FieldDescriptor {
        name: "profile",
        alias: None,
        schema: &PROFILE_NODE,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
    FieldDescriptor {
        name: "sessions",
        alias: None,
        schema: &SESSIONS_NODE,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
];
static USER: SchemaDescriptor =
    SchemaDescriptor { name: "User", unknown_fields: UnknownFieldsPolicy::Reject, fields: USER_FIELDS };

fn text(value: &str) -> JsonValue {
    JsonValue::String(String::from(value))
}

fn object(pairs: &[(&str, JsonValue)]) -> JsonValue {
    JsonValue::Object(
        pairs.iter().map(|(key, value)| (String::from(*key), value.clone())).collect::<BTreeMap<_, _>>(),
    )
}

fn sample() -> JsonValue {
    object(&[
        ("name", text("amy")),
        ("v1_handle", text("amy-1")),
        ("email", text("amy@example.test")),
        ("password_hash", text("hash-value")),
        ("internal_note", text("flagged")),
        ("profile", object(&[("bio", text("hi")), ("gov_id", text("X-123"))])),
        (
            "sessions",
            JsonValue::Array(vec![object(&[("token", text("tok-value")), ("ua", text("agent"))])]),
        ),
        ("extra", text("undeclared")),
    ])
}

fn rendered(value: &JsonValue) -> String {
    orion_codec::to_json_string(value).expect("render projected")
}

#[test]
fn public_role_never_receives_restricted_fields() {
    let projected = project_for_role(&sample(), &USER, ProjectionRole::Public);
    let out = rendered(&projected);
    assert_eq!(
        out,
        "{\"name\":\"amy\",\"profile\":{\"bio\":\"hi\"},\"sessions\":[{\"ua\":\"agent\"}],\"v1_handle\":\"amy-1\"}"
    );
    for leaked in ["amy@example.test", "hash-value", "flagged", "X-123", "tok-value", "undeclared"] {
        assert!(!out.contains(leaked), "public projection leaked {leaked}: {out}");
    }
    for absent_key in ["\"email\"", "\"password_hash\"", "\"internal_note\"", "\"gov_id\"", "\"token\""] {
        assert!(!out.contains(absent_key), "public projection kept key {absent_key}: {out}");
    }
}

#[test]
fn authenticated_and_admin_roles_widen_without_exposing_secrets() {
    let auth = rendered(&project_for_role(&sample(), &USER, ProjectionRole::Authenticated));
    assert!(auth.contains("\"email\":\"amy@example.test\""), "authenticated sees email: {auth}");
    assert!(!auth.contains("gov_id"), "authenticated must not see gov_id: {auth}");
    assert!(!auth.contains("password_hash"), "secret stays hidden: {auth}");

    let admin = rendered(&project_for_role(&sample(), &USER, ProjectionRole::Admin));
    assert!(admin.contains("\"gov_id\":\"X-123\""), "admin sees gov_id: {admin}");
    assert!(admin.contains("\"internal_note\":\"flagged\""), "admin sees operator fields: {admin}");
    assert!(!admin.contains("hash-value"), "secret never projected even for admin: {admin}");
    assert!(!admin.contains("tok-value"), "nested secret never projected: {admin}");
    assert!(!admin.contains("undeclared"), "unknown fields dropped for every role: {admin}");
}

#[test]
fn context_projection_uses_only_the_context_role() {
    let value = sample();
    let public_ctx = CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([3; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Public,
    );
    let public_out = rendered(&project_for_context(&value, &USER, &public_ctx));
    assert!(!public_out.contains("amy@example.test"), "context public role hides email: {public_out}");

    let admin_ctx = CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([3; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Admin,
    );
    let admin_out = rendered(&project_for_context(&value, &USER, &admin_ctx));
    assert!(admin_out.contains("amy@example.test"), "context admin role shows email: {admin_out}");
    assert!(!admin_out.contains("hash-value"), "context admin still hides secrets: {admin_out}");
}

#[test]
fn non_object_roots_pass_through_unchanged() {
    let scalar = JsonValue::String(String::from("plain"));
    assert_eq!(project_for_role(&scalar, &USER, ProjectionRole::Public), scalar);
}

#[test]
fn root_array_is_projected_elementwise() {
    let list = JsonValue::Array(vec![sample(), sample()]);
    let out = rendered(&project_for_role(&list, &USER, ProjectionRole::Public));
    assert!(!out.contains("hash-value"), "root array elements filtered: {out}");
    assert!(!out.contains("amy@example.test"), "root array elements filtered: {out}");
    assert!(out.contains("\"name\":\"amy\""), "public fields survive: {out}");
}

#[test]
fn shape_mismatches_degrade_fail_closed() {
    // Primitive (string) field carrying an object payload.
    let mut value = sample();
    if let JsonValue::Object(map) = &mut value {
        map.insert(String::from("name"), object(&[("password_hash", text("hash-value"))]));
        map.insert(String::from("sessions"), object(&[("token", text("tok-value"))]));
    }
    let out = rendered(&project_for_role(&value, &USER, ProjectionRole::Public));
    assert!(out.contains("\"name\":{}"), "primitive+object mismatch empties: {out}");
    assert!(out.contains("\"sessions\":{}"), "sequence+object mismatch empties: {out}");
    assert!(!out.contains("hash-value"), "mismatch must not leak: {out}");
    assert!(!out.contains("tok-value"), "mismatch must not leak: {out}");
}

static OPT_PROFILE_NODE: SchemaNode = SchemaNode::Option(&PROFILE_NODE);
static PATCH_SESSIONS_NODE: SchemaNode = SchemaNode::Patch(&SESSIONS_NODE);
static MAP_PROFILE_NODE: SchemaNode = SchemaNode::Map(&STR, &PROFILE_NODE);
static ACCOUNT_STATE_ENUM: &[orion_contracts::VariantDescriptor] = &[
    orion_contracts::VariantDescriptor { name: "Active", payload: Some(&PROFILE_NODE) },
    orion_contracts::VariantDescriptor { name: "Banned", payload: None },
];
static ENUM_NODE: SchemaNode = SchemaNode::Enum(ACCOUNT_STATE_ENUM);

static BRANCH_FIELDS: &[FieldDescriptor] = &[
    FieldDescriptor {
        name: "profile_opt",
        alias: None,
        schema: &OPT_PROFILE_NODE,
        presence: Presence::Optional,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
    FieldDescriptor {
        name: "sessions_patch",
        alias: None,
        schema: &PATCH_SESSIONS_NODE,
        presence: Presence::Patch,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
    FieldDescriptor {
        name: "attrs",
        alias: None,
        schema: &MAP_PROFILE_NODE,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
    FieldDescriptor {
        name: "state",
        alias: None,
        schema: &ENUM_NODE,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
];
static BRANCH: SchemaDescriptor =
    SchemaDescriptor { name: "Branch", unknown_fields: UnknownFieldsPolicy::Reject, fields: BRANCH_FIELDS };

#[test]
fn option_patch_map_and_enum_recursion_filter_nested_objects() {
    let value = object(&[
        ("profile_opt", object(&[("bio", text("b")), ("gov_id", text("G1"))])),
        (
            "sessions_patch",
            JsonValue::Array(vec![object(&[("token", text("tok")), ("ua", text("agent"))])]),
        ),
        ("attrs", object(&[("p1", object(&[("bio", text("b2")), ("gov_id", text("G2"))]))])),
        ("state", object(&[("Active", object(&[("bio", text("b3")), ("gov_id", text("G3"))]))])),
    ]);
    let out = rendered(&project_for_role(&value, &BRANCH, ProjectionRole::Public));
    for leaked in ["G1", "G2", "G3", "\"tok\""] {
        assert!(!out.contains(leaked), "branch recursion leaked {leaked}: {out}");
    }
    assert!(out.contains("\"bio\":\"b3\""), "enum payload public field survives: {out}");
    assert!(out.contains("\"ua\":\"agent\""), "patch sequence public field survives: {out}");
}

#[test]
fn enum_multi_entry_and_unknown_variant_degrade_to_empty_object() {
    let multi = object(&[
        ("state", object(&[("Active", object(&[("bio", text("b"))])), ("Banned", JsonValue::Null)])),
    ]);
    let out = rendered(&project_for_role(&multi, &BRANCH, ProjectionRole::Public));
    assert!(out.contains("\"state\":{}"), "multi-entry enum empties: {out}");

    let unknown = object(&[("state", object(&[("Mystery", object(&[("gov_id", text("G"))]))]))]);
    let out = rendered(&project_for_role(&unknown, &BRANCH, ProjectionRole::Public));
    assert!(out.contains("\"state\":{}"), "unknown variant empties: {out}");
    assert!(!out.contains("\"G\""), "unknown variant payload must not leak: {out}");

    let unit = object(&[("state", text("Banned"))]);
    let out = rendered(&project_for_role(&unit, &BRANCH, ProjectionRole::Public));
    assert!(out.contains("\"state\":\"Banned\""), "string unit form passes through: {out}");

    let bare_array = object(&[("state", JsonValue::Array(vec![object(&[("gov_id", text("G"))])]))]);
    let out = rendered(&project_for_role(&bare_array, &BRANCH, ProjectionRole::Public));
    assert!(out.contains("\"state\":[]"), "bare-array enum value empties: {out}");
    assert!(!out.contains("\"G\""), "bare-array enum payload must not leak: {out}");
}

static COLLISION_FIELDS: &[FieldDescriptor] = &[
    FieldDescriptor {
        name: "passwd",
        alias: Some("handle"),
        schema: &STR,
        presence: Presence::Required,
        sensitivity: Sensitivity::Secret,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Admin,
    },
    FieldDescriptor {
        name: "handle",
        alias: None,
        schema: &STR,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
];
static COLLISION: SchemaDescriptor = SchemaDescriptor {
    name: "Collision",
    unknown_fields: UnknownFieldsPolicy::Reject,
    fields: COLLISION_FIELDS,
};

#[test]
fn canonical_name_wins_over_colliding_alias() {
    let value = object(&[("handle", text("amy-1"))]);
    let out = rendered(&project_for_role(&value, &COLLISION, ProjectionRole::Public));
    assert_eq!(out, "{\"handle\":\"amy-1\"}", "canonical public field owns the key");
}
