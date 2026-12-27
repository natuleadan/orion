//! Static schema enforcement for MCP tool arguments.

use core::fmt;

use orion_codec::json::JsonValue;
use orion_contracts::{Presence, PrimitiveKind, SchemaDescriptor, SchemaNode, UnknownFieldsPolicy};
use std::collections::BTreeMap;

/// Category of the first schema mismatch detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ViolationKind {
    /// Root arguments value was not an object.
    NotAnObject,
    /// A required declared field was absent.
    MissingField,
    /// A present field did not match its declared node.
    WrongType,
    /// Field was not declared and unknown fields are rejected.
    UnknownField,
}

impl fmt::Display for ViolationKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::NotAnObject => "expected object",
            Self::MissingField => "missing field",
            Self::WrongType => "wrong type",
            Self::UnknownField => "unknown field",
        };
        formatter.write_str(message)
    }
}

/// First schema mismatch found in a tool arguments object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaViolation {
    field: String,
    kind: ViolationKind,
}

impl SchemaViolation {
    fn new(field: &str, kind: ViolationKind) -> Self {
        Self {
            field: field.to_owned(),
            kind,
        }
    }

    /// Returns the offending field name, or an empty string for the root value.
    #[must_use]
    pub fn field(&self) -> &str {
        &self.field
    }

    /// Returns the mismatch category.
    #[must_use]
    pub const fn kind(&self) -> ViolationKind {
        self.kind
    }
}

impl fmt::Display for SchemaViolation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.field.is_empty() {
            write!(formatter, "arguments {}", self.kind)
        } else {
            write!(formatter, "field {} {}", self.field, self.kind)
        }
    }
}

impl std::error::Error for SchemaViolation {}

/// Validates a JSON arguments object against a static [`SchemaDescriptor`].
///
/// # Errors
///
/// Returns the first [`SchemaViolation`] for a non-object root, an absent
/// required field, a type mismatch, or an undeclared field when the descriptor
/// rejects unknown fields. Declared constraints are enforced separately by the
/// codec layer.
pub fn validate_arguments(
    descriptor: &'static SchemaDescriptor,
    value: &JsonValue,
) -> Result<(), SchemaViolation> {
    let JsonValue::Object(fields) = value else {
        return Err(SchemaViolation::new("", ViolationKind::NotAnObject));
    };
    if descriptor.unknown_fields == UnknownFieldsPolicy::Reject {
        for key in fields.keys() {
            let declared = descriptor
                .fields
                .iter()
                .any(|field| field.name == key || field.alias == Some(key.as_str()));
            if !declared {
                return Err(SchemaViolation::new(key, ViolationKind::UnknownField));
            }
        }
    }
    for field in descriptor.fields {
        let present = fields
            .get(field.name)
            .or_else(|| field.alias.and_then(|alias| fields.get(alias)));
        match present {
            Some(node) if !node_matches(field.schema, node) => {
                return Err(SchemaViolation::new(field.name, ViolationKind::WrongType));
            }
            None if field.presence == Presence::Required => {
                return Err(SchemaViolation::new(field.name, ViolationKind::MissingField));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Returns a minimal default `{"type":"object"}` schema for tools without descriptors.
#[must_use]
pub fn default_input_schema() -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert(String::from("type"), JsonValue::String(String::from("object")));
    JsonValue::Object(obj)
}

/// Renders a static [`SchemaDescriptor`] as a JSON Schema object for MCP `tools/list`.
#[must_use]
pub fn schema_to_json_schema(descriptor: &'static SchemaDescriptor) -> JsonValue {
    let mut properties = BTreeMap::new();
    let mut required = Vec::new();
    for field in descriptor.fields {
        properties.insert(String::from(field.name), node_to_json_schema(field.schema));
        if field.presence == Presence::Required {
            required.push(JsonValue::String(String::from(field.name)));
        }
    }
    let mut out = BTreeMap::new();
    out.insert(String::from("type"), JsonValue::String(String::from("object")));
    out.insert(String::from("properties"), JsonValue::Object(properties));
    if !required.is_empty() {
        out.insert(String::from("required"), JsonValue::Array(required));
    }
    out.insert(
        String::from("additionalProperties"),
        JsonValue::Bool(descriptor.unknown_fields != UnknownFieldsPolicy::Reject),
    );
    JsonValue::Object(out)
}

fn node_to_json_schema(node: &'static SchemaNode) -> JsonValue {
    let mut obj = BTreeMap::new();
    match node {
        SchemaNode::Option(inner) | SchemaNode::Patch(inner) => return node_to_json_schema(inner),
        SchemaNode::Primitive(kind) => {
            let ty = match kind {
                PrimitiveKind::Bool => "boolean",
                PrimitiveKind::U32 | PrimitiveKind::U64 | PrimitiveKind::I32 | PrimitiveKind::I64 => "integer",
                PrimitiveKind::F64 => "number",
                _ => "string",
            };
            obj.insert(String::from("type"), JsonValue::String(String::from(ty)));
        }
        SchemaNode::Sequence(inner) => {
            obj.insert(String::from("type"), JsonValue::String(String::from("array")));
            obj.insert(String::from("items"), node_to_json_schema(inner));
        }
        SchemaNode::Map(_, inner) => {
            obj.insert(String::from("type"), JsonValue::String(String::from("object")));
            obj.insert(String::from("additionalProperties"), node_to_json_schema(inner));
        }
        SchemaNode::Object(descriptor) => return schema_to_json_schema(descriptor),
        SchemaNode::Enum(variants) => {
            obj.insert(String::from("type"), JsonValue::String(String::from("string")));
            let list: Vec<JsonValue> = variants
                .iter()
                .map(|variant| JsonValue::String(String::from(variant.name)))
                .collect();
            obj.insert(String::from("enum"), JsonValue::Array(list));
        }
        _ => {
            obj.insert(String::from("type"), JsonValue::String(String::from("object")));
        }
    }
    JsonValue::Object(obj)
}

fn node_matches(node: &'static SchemaNode, value: &JsonValue) -> bool {
    match (node, value) {
        (SchemaNode::Option(inner), JsonValue::Null) => {
            let _ = inner;
            true
        }
        (SchemaNode::Option(inner) | SchemaNode::Patch(inner), other) => node_matches(inner, other),
        (SchemaNode::Primitive(kind), other) => primitive_matches(*kind, other),
        (SchemaNode::Sequence(inner), JsonValue::Array(items)) => {
            items.iter().all(|item| node_matches(inner, item))
        }
        (SchemaNode::Map(_, inner), JsonValue::Object(fields)) => {
            fields.values().all(|item| node_matches(inner, item))
        }
        (SchemaNode::Object(descriptor), JsonValue::Object(_)) => {
            validate_arguments(descriptor, value).is_ok()
        }
        (SchemaNode::Enum(variants), JsonValue::String(text)) => {
            variants.iter().any(|variant| variant.name == text)
        }
        _ => false,
    }
}

fn primitive_matches(kind: PrimitiveKind, value: &JsonValue) -> bool {
    match (kind, value) {
        (PrimitiveKind::U32 | PrimitiveKind::U64, JsonValue::Integer(number)) => *number >= 0,
        (PrimitiveKind::U32, JsonValue::RawNumber(lexeme)) => lexeme.parse::<u32>().is_ok(),
        (PrimitiveKind::U64, JsonValue::RawNumber(lexeme)) => lexeme.parse::<u64>().is_ok(),
        (PrimitiveKind::F64, JsonValue::RawNumber(lexeme)) => lexeme.parse::<f64>().is_ok_and(f64::is_finite),
        (PrimitiveKind::Bool, JsonValue::Bool(_))
        | (PrimitiveKind::I32 | PrimitiveKind::I64, JsonValue::Integer(_))
        | (PrimitiveKind::F64, JsonValue::Float(_) | JsonValue::Integer(_))
        | (
            PrimitiveKind::Str
            | PrimitiveKind::Bytes
            | PrimitiveKind::Uuid
            | PrimitiveKind::Timestamp
            | PrimitiveKind::Decimal,
            JsonValue::String(_),
        ) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use orion_codec::json::parse_json;
    use orion_contracts::{
        FieldDescriptor, Presence, PrimitiveKind, ProjectionRole, SchemaDescriptor, SchemaNode,
        Sensitivity, UnknownFieldsPolicy,
    };

    use super::{primitive_matches, validate_arguments, ViolationKind};
    use crate::mcp::{McpOriginGuard, ToolAccess, ToolPolicy};
    use crate::mcp_adapter::{EchoToolHandler, McpAdapter};

    static QUERY: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
    static ECHO_FIELDS: &[FieldDescriptor] = &[FieldDescriptor {
        name: "query",
        alias: None,
        schema: &QUERY,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    }];
    static ECHO_ARGS: SchemaDescriptor = SchemaDescriptor {
        name: "EchoArgs",
        unknown_fields: UnknownFieldsPolicy::Reject,
        fields: ECHO_FIELDS,
    };

    #[test]
    fn raw_number_matches_numeric_primitives() {
        let raw = orion_codec::JsonValue::RawNumber(String::from("9223372036854775808"));
        assert!(primitive_matches(PrimitiveKind::U64, &raw), "raw above i64 matches U64");
        assert!(!primitive_matches(PrimitiveKind::U32, &raw), "raw above i64 does not match U32");
        assert!(!primitive_matches(PrimitiveKind::I64, &raw), "raw above i64 does not match I64");
        assert!(primitive_matches(PrimitiveKind::F64, &raw), "finite raw lexeme matches F64");
    }

    fn adapter() -> McpAdapter {
        McpAdapter::new(McpOriginGuard::new(["https://app.example.com"]))
            .with_tool(
                "echo",
                ToolPolicy::new(None::<&str>, ToolAccess::ReadWrite, 4_096),
            )
            .with_schema("echo", &ECHO_ARGS)
            .with_handler(Box::new(EchoToolHandler))
    }

    fn headers() -> BTreeMap<String, String> {
        let mut headers = BTreeMap::new();
        headers.insert(
            String::from("origin"),
            String::from("https://app.example.com"),
        );
        headers.insert(String::from("host"), String::from("api.example.com"));
        headers
    }

    fn call(arguments: &str) -> Vec<u8> {
        format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"echo","arguments":{arguments}}}}}"#
        )
        .into_bytes()
    }

    #[test]
    fn schema_is_enforced_alongside_authz_max_bytes_and_method_lookup() {
        let adapter = adapter();
        let accepted = adapter
            .handle(&call(r#"{"query":"hi"}"#), &headers())
            .expect("accepted call");
        let body = String::from_utf8(accepted.body).expect("utf-8 body");
        assert!(body.contains("\"result\""), "body {body}");
        assert!(!body.contains("\"error\""), "body {body}");

        let invalid = adapter
            .handle(&call(r#"{"query":7}"#), &headers())
            .expect("schema answer");
        let body = String::from_utf8(invalid.body).expect("utf-8 body");
        assert!(body.contains("-32602"), "body {body}");

        let unknown = adapter
            .handle(
                br#"{"jsonrpc":"2.0","id":2,"method":"tools/unknown"}"#,
                &headers(),
            )
            .expect("method answer");
        let body = String::from_utf8(unknown.body).expect("utf-8 body");
        assert!(body.contains("-32601"), "body {body}");

        let mut hostile = headers();
        hostile.insert(String::from("origin"), String::from("https://evil.example"));
        assert!(
            adapter.handle(&call(r#"{"query":"hi"}"#), &hostile).is_err(),
            "untrusted origin is rejected before dispatch"
        );
    }

    #[test]
    fn max_bytes_rejects_the_body_before_dispatch() {
        let adapter = adapter().with_max_bytes(64);
        let body = call(r#"{"query":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#);
        assert!(body.len() > 64, "fixture exceeds the cap");
        let result = adapter.handle(&body, &headers()).expect("parse answer");
        let body = String::from_utf8(result.body).expect("utf-8 body");
        assert!(body.contains("-32700"), "body {body}");
    }

    #[test]
    fn validator_reports_missing_unknown_and_wrong_type_fields() {
        let empty = parse_json("{}").expect("empty object");
        assert_eq!(
            validate_arguments(&ECHO_ARGS, &empty)
                .expect_err("required field")
                .kind(),
            ViolationKind::MissingField
        );
        let extra = parse_json(r#"{"query":"x","extra":1}"#).expect("extra field");
        assert_eq!(
            validate_arguments(&ECHO_ARGS, &extra)
                .expect_err("unknown field")
                .kind(),
            ViolationKind::UnknownField
        );
        let wrong = parse_json(r#"{"query":false}"#).expect("wrong type");
        let violation = validate_arguments(&ECHO_ARGS, &wrong).expect_err("wrong type");
        assert_eq!(violation.kind(), ViolationKind::WrongType);
        assert_eq!(violation.field(), "query");
    }
}
