//! `OpenAPI` 3.1 document builder with merged `PathItem`s and RFC 9457 `$ref` error schemas.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::error::CodecError;
use crate::json::{JsonValue, to_json_string};
use orion_contracts::{
    Constraint, FieldDescriptor, ParamKind, Presence, PrimitiveKind, SchemaDescriptor, SchemaNode,
    Sensitivity,
};

/// `OpenAPI` operation specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationSpec {
 /// Operation summary.
    pub summary: String,
 /// HTTP status codes documented for this operation.
    pub status_codes: Vec<u16>,
}

/// `OpenAPI` 3.1 specification builder.
#[derive(Debug, Clone, PartialEq)]
pub struct OpenApiDocument {
    title: String,
    version: String,
    paths: BTreeMap<String, BTreeMap<String, OperationSpec>>,
    schemas: BTreeMap<String, JsonValue>,
}

impl OpenApiDocument {
 /// Creates a new [`OpenApiDocument`].
    pub fn new(title: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            version: version.into(),
            paths: BTreeMap::new(),
            schemas: BTreeMap::new(),
        }
    }

 /// Projects a [`SchemaDescriptor`] and its [`Constraint`]s into `components.schemas`.
    pub fn register_schema(&mut self, schema: &SchemaDescriptor) {
        self.schemas
            .insert(String::from(schema.name), project_descriptor(schema));
    }

 /// Registers an operation, merging multiple HTTP methods under the same `PathItem`.
    pub fn add_operation(
        &mut self,
        path: impl Into<String>,
        method: &str,
        spec: OperationSpec,
    ) {
        let methods = self.paths.entry(path.into()).or_default();
        methods.insert(method.to_ascii_lowercase(), spec);
    }

 /// Renders the `OpenAPI` 3.1 JSON string with RFC 9457 `ProblemDetails` `$ref` on `>=400`.
 ///
 /// # Errors
 ///
 /// Returns [`CodecError`] if JSON serialization fails.
    pub fn to_json(&self) -> Result<String, CodecError> {
        let mut root = BTreeMap::new();
        root.insert(String::from("openapi"), JsonValue::String(String::from("3.1.0")));

        let mut info = BTreeMap::new();
        info.insert(String::from("title"), JsonValue::String(self.title.clone()));
        info.insert(String::from("version"), JsonValue::String(self.version.clone()));
        root.insert(String::from("info"), JsonValue::Object(info));

        let mut paths_obj = BTreeMap::new();
        for (path, methods) in &self.paths {
            let mut path_item = BTreeMap::new();
            for (method, spec) in methods {
                let mut op = BTreeMap::new();
                op.insert(String::from("summary"), JsonValue::String(spec.summary.clone()));
                let mut responses = BTreeMap::new();
                for &code in &spec.status_codes {
                    let mut resp = BTreeMap::new();
                    resp.insert(
                        String::from("description"),
                        JsonValue::String(if code >= 400 {
                            String::from("RFC 9457 problem response")
                        } else {
                            String::from("OK")
                        }),
                    );
                    if code >= 400 {
                        let mut ref_obj = BTreeMap::new();
                        ref_obj.insert(
                            String::from("$ref"),
                            JsonValue::String(String::from("#/components/schemas/ProblemDetails")),
                        );
                        let mut app_problem = BTreeMap::new();
                        app_problem.insert(String::from("schema"), JsonValue::Object(ref_obj));
                        let mut content = BTreeMap::new();
                        content.insert(
                            String::from("application/problem+json"),
                            JsonValue::Object(app_problem),
                        );
                        resp.insert(String::from("content"), JsonValue::Object(content));
                    }
                    responses.insert(alloc::format!("{code}"), JsonValue::Object(resp));
                }
                op.insert(String::from("responses"), JsonValue::Object(responses));
                path_item.insert(method.clone(), JsonValue::Object(op));
            }
            paths_obj.insert(path.clone(), JsonValue::Object(path_item));
        }
        root.insert(String::from("paths"), JsonValue::Object(paths_obj));

        let mut schemas = self.schemas.clone();
        let mut problem = BTreeMap::new();
        problem.insert(String::from("type"), JsonValue::String(String::from("object")));
        schemas.insert(String::from("ProblemDetails"), JsonValue::Object(problem));
        let mut components = BTreeMap::new();
        components.insert(String::from("schemas"), JsonValue::Object(schemas));
        root.insert(String::from("components"), JsonValue::Object(components));

        to_json_string(&JsonValue::Object(root))
    }
}

fn project_descriptor(schema: &SchemaDescriptor) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert(String::from("type"), JsonValue::String(String::from("object")));
    let mut props = BTreeMap::new();
    let mut required = Vec::new();
    for field in schema.fields {
        if matches!(field.sensitivity, Sensitivity::Secret) {
            continue;
        }
        props.insert(String::from(field.name), project_field(field));
        if matches!(field.presence, Presence::Required) {
            required.push(JsonValue::String(String::from(field.name)));
        }
    }
    obj.insert(String::from("properties"), JsonValue::Object(props));
    if !required.is_empty() {
        obj.insert(String::from("required"), JsonValue::Array(required));
    }
    JsonValue::Object(obj)
}

fn project_field(field: &FieldDescriptor) -> JsonValue {
    let mut map = project_node(field.schema);
    for constraint in field.constraints {
        match *constraint {
            Constraint::Length { min, max } => {
                map.insert(String::from("minLength"), JsonValue::Integer(i64::try_from(min).unwrap_or(i64::MAX)));
                map.insert(String::from("maxLength"), JsonValue::Integer(i64::try_from(max).unwrap_or(i64::MAX)));
            }
            Constraint::RangeI64 { min, max } => {
                map.insert(String::from("minimum"), JsonValue::Integer(min));
                map.insert(String::from("maximum"), JsonValue::Integer(max));
            }
            Constraint::RangeU64 { min, max } => {
                map.insert(String::from("minimum"), JsonValue::Integer(i64::try_from(min).unwrap_or(i64::MAX)));
                map.insert(String::from("maximum"), JsonValue::Integer(i64::try_from(max).unwrap_or(i64::MAX)));
            }
            Constraint::Email => {
                map.insert(String::from("format"), JsonValue::String(String::from("email")));
            }
            Constraint::Uri => {
                map.insert(String::from("format"), JsonValue::String(String::from("uri")));
            }
            _ => {}
        }
    }
    JsonValue::Object(map)
}

fn project_node(node: &SchemaNode) -> BTreeMap<String, JsonValue> {
    let mut map = BTreeMap::new();
    match *node {
        SchemaNode::Primitive(kind) => {
            let (ty, fmt) = match kind {
                PrimitiveKind::Bool => ("boolean", None),
                PrimitiveKind::I32 => ("integer", Some("int32")),
                PrimitiveKind::I64 | PrimitiveKind::U32 | PrimitiveKind::U64 => ("integer", Some("int64")),
                PrimitiveKind::F64 => ("number", Some("double")),
                PrimitiveKind::Bytes => ("string", Some("byte")),
                PrimitiveKind::Uuid => ("string", Some("uuid")),
                PrimitiveKind::Timestamp => ("string", Some("date-time")),
                _ => ("string", None),
            };
            map.insert(String::from("type"), JsonValue::String(String::from(ty)));
            if let Some(f) = fmt {
                map.insert(String::from("format"), JsonValue::String(String::from(f)));
            }
        }
        SchemaNode::Option(inner) | SchemaNode::Patch(inner) => return project_node(inner),
        SchemaNode::Sequence(inner) => {
            map.insert(String::from("type"), JsonValue::String(String::from("array")));
            map.insert(String::from("items"), JsonValue::Object(project_node(inner)));
        }
        SchemaNode::Map(_, val) => {
            map.insert(String::from("type"), JsonValue::String(String::from("object")));
            map.insert(String::from("additionalProperties"), JsonValue::Object(project_node(val)));
        }
        SchemaNode::Object(desc) => {
            map.insert(String::from("$ref"), JsonValue::String(alloc::format!("#/components/schemas/{}", desc.name)));
        }
        SchemaNode::Enum(variants) => {
            let alternatives: Vec<JsonValue> = variants
                .iter()
                .map(|variant| {
                    let mut branch = BTreeMap::new();
                    branch.insert(
                        String::from("const"),
                        JsonValue::String(String::from(variant.name)),
                    );
                    if let Some(payload) = variant.payload {
                        branch.insert(
                            String::from("payload"),
                            JsonValue::Object(project_node(payload)),
                        );
                    }
                    JsonValue::Object(branch)
                })
                .collect();
            let mut discriminator = BTreeMap::new();
            discriminator.insert(
                String::from("propertyName"),
                JsonValue::String(String::from("kind")),
            );
            map.insert(String::from("oneOf"), JsonValue::Array(alternatives));
            map.insert(String::from("discriminator"), JsonValue::Object(discriminator));
        }
        _ => {
            map.insert(String::from("type"), JsonValue::String(String::from("object")));
        }
    }
    map
}

/// Projects a neutral [`ParamKind`] into an `OpenAPI` 3.1 schema type.
#[must_use]
pub const fn project_param_kind(kind: ParamKind) -> &'static str {
    match kind {
        ParamKind::ParseInt | ParamKind::DefaultValue => "integer",
        ParamKind::ParseBool => "boolean",
        _ => "string",
    }
}

#[cfg(test)]
mod param_kind_tests {
    use orion_contracts::{ParamKind, SchemaNode, VariantDescriptor};

    use super::{JsonValue, project_node, project_param_kind};

    #[test]
    fn all_param_kinds_project_to_schema_types() {
        assert_eq!(project_param_kind(ParamKind::ParseInt), "integer");
        assert_eq!(project_param_kind(ParamKind::ParseBool), "boolean");
        assert_eq!(project_param_kind(ParamKind::ParseUuid), "string");
        assert_eq!(project_param_kind(ParamKind::DefaultValue), "integer");
        assert_eq!(project_param_kind(ParamKind::Trim), "string");
    }

    #[test]
    fn enum_schema_projects_one_of_and_discriminator() {
        static VARIANTS: [VariantDescriptor; 2] = [
            VariantDescriptor {
                name: "Data",
                payload: None,
            },
            VariantDescriptor {
                name: "Control",
                payload: None,
            },
        ];
        static NODE: SchemaNode = SchemaNode::Enum(&VARIANTS);
        let map = project_node(&NODE);
        assert!(matches!(map.get("oneOf"), Some(JsonValue::Array(v)) if v.len() == 2));
        let Some(JsonValue::Object(discriminator)) = map.get("discriminator") else {
            panic!("discriminator must be an object")
        };
        assert!(matches!(
            discriminator.get("propertyName"),
            Some(JsonValue::String(name)) if name == "kind"
        ));
    }
}
