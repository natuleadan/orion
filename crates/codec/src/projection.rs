//! Role-based field projection for serialized output values.
//!
//! Projection is egress filtering anchored to the schema: fields whose
//! descriptor is not visible to the projecting role are removed
//! entirely (never emitted empty or `null`), nested objects, sequences
//! of objects, maps, and enum payloads recurse through their declared
//! sub-schemas, and fields absent from the schema are dropped. Dropping
//! undeclared fields is fail-closed: what the schema does not declare
//! never crosses the boundary, regardless of the descriptor's
//! unknown-fields decode policy. Schema/value shape mismatches degrade
//! to an empty container of the same kind instead of passing through.
//! Field keys match by canonical name first, then declared previous-version
//! alias; the producer's key is preserved in the output. Enum values
//! are single-entry objects (`{"Variant": payload}`); string unit
//! forms pass through. Map keys pass through unchanged, so maps must
//! never be keyed by sensitive values. Direct callers project
//! values before encoding; the facade pipeline additionally applies
//! this projection on serialized JSON egress when a route declares
//! an output schema (`RoutePolicy::output_schema`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use orion_contracts::{ProjectionRole, SchemaDescriptor, SchemaNode, VariantDescriptor};

use crate::json::{JsonValue, parse_json};

/// Projects `value` for `role` according to `schema`.
///
/// Object roots are field-filtered; array roots are projected
/// elementwise against the same schema; scalar roots pass through.
/// Schema/value shape mismatches degrade fail-closed to an empty
/// container of the same kind.
///
/// # Examples
///
/// ```
/// use orion_codec::json::JsonValue;
/// use orion_codec::projection::project_for_role;
/// use orion_contracts::{
///     FieldDescriptor, Presence, PrimitiveKind, ProjectionRole, SchemaDescriptor, SchemaNode,
///     Sensitivity, UnknownFieldsPolicy,
/// };
///
/// static STR: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
/// static FIELDS: &[FieldDescriptor] = &[
///     FieldDescriptor {
///         name: "name",
///         alias: None,
///         schema: &STR,
///         presence: Presence::Required,
///         sensitivity: Sensitivity::Normal,
///         constraints: &[],
///         default_value: None,
///         min_role: ProjectionRole::Public,
///     },
///     FieldDescriptor {
///         name: "email",
///         alias: None,
///         schema: &STR,
///         presence: Presence::Required,
///         sensitivity: Sensitivity::Pii,
///         constraints: &[],
///         default_value: None,
///         min_role: ProjectionRole::Authenticated,
///     },
/// ];
/// static DTO: SchemaDescriptor =
///     SchemaDescriptor { name: "Account", unknown_fields: UnknownFieldsPolicy::Reject, fields: FIELDS };
///
/// let value = orion_codec::parse_json(r#"{"name":"amy","email":"amy@example.test"}"#)
///     .expect("valid json");
/// let projected = project_for_role(&value, &DTO, ProjectionRole::Public);
/// assert_eq!(
///     orion_codec::to_json_string(&projected).expect("render"),
///     "{\"name\":\"amy\"}"
/// );
/// ```
#[must_use]
pub fn project_for_role(
    value: &JsonValue,
    schema: &SchemaDescriptor,
    role: ProjectionRole,
) -> JsonValue {
    match value {
        JsonValue::Object(map) => JsonValue::Object(project_object(map, schema, role)),
        JsonValue::Array(items) => {
            JsonValue::Array(items.iter().map(|item| project_for_role(item, schema, role)).collect())
        }
        other => other.clone(),
    }
}

/// Fills declared `default_value`s for absent fields, additively.
///
/// Present values always win (matched by canonical name or alias);
/// an unparsable default is skipped rather than failing the fill.
/// Nested object and sequence-of-object fields recurse. Fields the
/// schema does not declare pass through untouched: this helper never
/// drops data (that is [`project_for_role`]'s job).
///
/// # Examples
///
/// ```
/// use orion_codec::JsonValue;
/// use orion_codec::projection::apply_schema_defaults;
/// use orion_contracts::{
///     FieldDescriptor, Presence, PrimitiveKind, ProjectionRole, SchemaDescriptor, SchemaNode,
///     Sensitivity, UnknownFieldsPolicy,
/// };
///
/// static INT: SchemaNode = SchemaNode::Primitive(PrimitiveKind::I64);
/// static FIELDS: &[FieldDescriptor] = &[FieldDescriptor {
///     name: "count",
///     alias: None,
///     schema: &INT,
///     presence: Presence::Optional,
///     sensitivity: Sensitivity::Normal,
///     constraints: &[],
///     default_value: Some("0"),
///     min_role: ProjectionRole::Public,
/// }];
/// static DTO: SchemaDescriptor =
///     SchemaDescriptor { name: "Counter", unknown_fields: UnknownFieldsPolicy::Ignore, fields: FIELDS };
///
/// let filled = apply_schema_defaults(&JsonValue::Object(Default::default()), &DTO);
/// assert_eq!(orion_codec::to_json_string(&filled).expect("render"), "{\"count\":0}");
/// ```
#[must_use]
pub fn apply_schema_defaults(value: &JsonValue, schema: &SchemaDescriptor) -> JsonValue {
    let JsonValue::Object(map) = value else {
        return value.clone();
    };
    let mut out = map.clone();
    for field in schema.fields {
        let present = out.contains_key(field.name) || field.alias.is_some_and(|alias| out.contains_key(alias));
        if !present && let Some(raw) = field.default_value && let Ok(parsed) = parse_json(raw) {
            out.insert(String::from(field.name), parsed);
        }
        let present_key = if out.contains_key(field.name) { Some(field.name) } else { field.alias.filter(|alias| out.contains_key(*alias)) };
        if let Some(key) = present_key && let Some(current) = out.get_mut(key) {
            *current = apply_defaults_for_node(current, field.schema);
        }
    }
    JsonValue::Object(out)
}

fn apply_defaults_for_node(value: &JsonValue, node: &SchemaNode) -> JsonValue {
    match (value, node) {
        (JsonValue::Object(_), SchemaNode::Object(sub)) => apply_schema_defaults(value, sub),
        (JsonValue::Array(items), SchemaNode::Sequence(inner)) => JsonValue::Array(items.iter().map(|item| apply_defaults_for_node(item, inner)).collect()),
        _ => value.clone(),
    }
}

/// Fail-closed result for a value whose shape contradicts its schema:
/// containers degrade to empty, scalars pass through unchanged.
fn mismatch(value: &JsonValue) -> JsonValue {
    match value {
        JsonValue::Object(_) => JsonValue::Object(BTreeMap::new()),
        JsonValue::Array(_) => JsonValue::Array(Vec::new()),
        other => other.clone(),
    }
}

/// Projects `value` for the role carried by `ctx`.
///
/// # Examples
///
/// ```
/// use orion_codec::json::JsonValue;
/// use orion_codec::projection::project_for_context;
/// use orion_contracts::{
///     CallContext, CancellationToken, CorrelationId, FieldDescriptor, Presence, PrimitiveKind,
///     ProjectionRole, ReadConsistency, SchemaDescriptor, SchemaNode, Sensitivity, TenantScope,
///     UnknownFieldsPolicy, Uuid,
/// };
///
/// static STR: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
/// static FIELDS: &[FieldDescriptor] = &[FieldDescriptor {
///     name: "token",
///     alias: None,
///     schema: &STR,
///     presence: Presence::Required,
///     sensitivity: Sensitivity::Secret,
///     constraints: &[],
///     default_value: None,
///     min_role: ProjectionRole::Admin,
/// }];
/// static DTO: SchemaDescriptor =
///     SchemaDescriptor { name: "Session", unknown_fields: UnknownFieldsPolicy::Reject, fields: FIELDS };
///
/// let ctx = CallContext::new(
///     TenantScope::Global,
///     CorrelationId::new(Uuid::from_bytes([7; 16])),
///     CancellationToken::new(),
///     ReadConsistency::Primary,
///     ProjectionRole::Admin,
/// );
/// let value = JsonValue::Object([(String::from("token"), JsonValue::String(String::from("s3cr3t")))].into_iter().collect());
/// let projected = project_for_context(&value, &DTO, &ctx);
/// assert_eq!(orion_codec::to_json_string(&projected).expect("render"), "{}");
/// ```
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
#[must_use]
pub fn project_for_context(
    value: &JsonValue,
    schema: &SchemaDescriptor,
    ctx: &orion_contracts::CallContext,
) -> JsonValue {
    project_for_role(value, schema, ctx.role())
}

fn project_object(
    map: &BTreeMap<String, JsonValue>,
    schema: &SchemaDescriptor,
    role: ProjectionRole,
) -> BTreeMap<String, JsonValue> {
    let mut out = BTreeMap::new();
    for (key, val) in map {
        // Canonical names win over aliases regardless of declaration
        // order, so a colliding alias cannot smuggle a key past the
        // field that canonically owns it.
        let Some(field) = schema
            .fields
            .iter()
            .find(|f| f.name == key.as_str())
            .or_else(|| schema.fields.iter().find(|f| f.alias == Some(key.as_str())))
        else {
            continue;
        };
        if !field.is_visible_to(role) {
            continue;
        }
        out.insert(key.clone(), project_value(val, field.schema, role));
    }
    out
}

fn project_value(value: &JsonValue, node: &SchemaNode, role: ProjectionRole) -> JsonValue {
    match node {
        // Primitives and future node kinds degrade through `mismatch`:
        // scalars pass through, containers contradicting the schema
        // become empty instead of crossing unfiltered.
        SchemaNode::Option(inner) | SchemaNode::Patch(inner) => project_value(value, inner, role),
        SchemaNode::Sequence(inner) => match value {
            JsonValue::Array(items) => JsonValue::Array(
                items.iter().map(|item| project_value(item, inner, role)).collect(),
            ),
            other => mismatch(other),
        },
        SchemaNode::Map(_, value_node) => match value {
            JsonValue::Object(map) => JsonValue::Object(
                map.iter()
                    .map(|(key, val)| (key.clone(), project_value(val, value_node, role)))
                    .collect(),
            ),
            other => mismatch(other),
        },
        SchemaNode::Object(descriptor) => match value {
            JsonValue::Object(map) => JsonValue::Object(project_object(map, descriptor, role)),
            other => mismatch(other),
        },
        SchemaNode::Enum(variants) => project_enum(value, variants, role),
        _ => mismatch(value),
    }
}

fn project_enum(
    value: &JsonValue,
    variants: &[VariantDescriptor],
    role: ProjectionRole,
) -> JsonValue {
    let JsonValue::Object(map) = value else {
        // String unit forms and scalars pass through; containers
        // degrade fail-closed instead of crossing unfiltered.
        return mismatch(value);
    };
    if map.len() != 1 {
        return JsonValue::Object(BTreeMap::new());
    }
    let Some((key, payload)) = map.iter().next() else {
        return JsonValue::Object(BTreeMap::new());
    };
    match variants
        .iter()
        .find(|variant| variant.name == key.as_str())
        .and_then(|variant| variant.payload)
    {
        Some(node) => {
            let mut out = BTreeMap::new();
            out.insert(key.clone(), project_value(payload, node, role));
            JsonValue::Object(out)
        }
        None => JsonValue::Object(BTreeMap::new()),
    }
}

#[cfg(test)]
mod defaults_tests {
    use alloc::string::String;

    use orion_contracts::{
        FieldDescriptor, Presence, PrimitiveKind, ProjectionRole, SchemaDescriptor, SchemaNode,
        Sensitivity, UnknownFieldsPolicy,
    };

    use super::apply_schema_defaults;
    use crate::json::{JsonValue, parse_json};

    static STR: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
    static INT: SchemaNode = SchemaNode::Primitive(PrimitiveKind::I64);
    static INNER_FIELDS: &[FieldDescriptor] = &[
        FieldDescriptor { name: "retries", alias: None, schema: &INT, presence: Presence::Optional, sensitivity: Sensitivity::Normal, constraints: &[], default_value: Some("3"), min_role: ProjectionRole::Public },
        FieldDescriptor { name: "broken", alias: None, schema: &INT, presence: Presence::Optional, sensitivity: Sensitivity::Normal, constraints: &[], default_value: Some("not json"), min_role: ProjectionRole::Public },
    ];
    static INNER: SchemaDescriptor = SchemaDescriptor { name: "Inner", unknown_fields: UnknownFieldsPolicy::Ignore, fields: INNER_FIELDS };
    static INNER_NODE: SchemaNode = SchemaNode::Object(&INNER);
    static FIELDS: &[FieldDescriptor] = &[
        FieldDescriptor { name: "label", alias: Some("old_label"), schema: &STR, presence: Presence::Optional, sensitivity: Sensitivity::Normal, constraints: &[], default_value: Some("\"fallback\""), min_role: ProjectionRole::Public },
        FieldDescriptor { name: "inner", alias: None, schema: &INNER_NODE, presence: Presence::Optional, sensitivity: Sensitivity::Normal, constraints: &[], default_value: None, min_role: ProjectionRole::Public },
    ];
    static DTO: SchemaDescriptor = SchemaDescriptor { name: "Outer", unknown_fields: UnknownFieldsPolicy::Ignore, fields: FIELDS };

    fn render(value: &JsonValue) -> String {
        crate::json_write::to_json_string(value).expect("render")
    }

    #[test]
    fn defaults_fill_missing_only_and_recurse() {
        let value = parse_json("{\"inner\":{},\"extra\":true}").expect("json");
        let filled = apply_schema_defaults(&value, &DTO);
        assert_eq!(render(&filled), "{\"extra\":true,\"inner\":{\"retries\":3},\"label\":\"fallback\"}", "missing defaults fill, bad default skipped, unknown passes through");
        let present = parse_json("{\"old_label\":\"kept\",\"inner\":{\"retries\":9}}").expect("json");
        let filled = apply_schema_defaults(&present, &DTO);
        assert_eq!(render(&filled), "{\"inner\":{\"retries\":9},\"old_label\":\"kept\"}", "present values (canonical or alias) always win");
        assert_eq!(apply_schema_defaults(&JsonValue::Null, &DTO), JsonValue::Null, "non-object roots pass through");
    }
}
