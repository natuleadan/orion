//! Parameter and request-body model for `OpenAPI` operations.
//!
//! Projection is schema-driven: fields of a [`SchemaDescriptor`] become
//! parameters in insertion order, `Secret` fields are excluded, and the
//! declared presence becomes the `OpenAPI` `required` flag.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use orion_contracts::{ParamKind, Presence, SchemaDescriptor, Sensitivity};

use crate::json::JsonValue;
use crate::openapi::project_field;

/// Location of an operation parameter in the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ParameterLocation {
    /// Query string pair.
    Query,
    /// Request header.
    Header,
    /// Path segment template.
    Path,
    /// Cookie.
    Cookie,
}

impl ParameterLocation {
    /// Returns the canonical `OpenAPI` `in` value of this location.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Header => "header",
            Self::Path => "path",
            Self::Cookie => "cookie",
        }
    }
}

/// One documented operation parameter.
#[derive(Debug, Clone, PartialEq)]
pub struct OperationParameter {
    /// Parameter name on the wire.
    pub name: String,
    /// Where the parameter travels.
    pub location: ParameterLocation,
    /// Whether the parameter must be present.
    pub required: bool,
    /// Projected field schema object.
    pub schema: JsonValue,
}

/// Documented request body of an operation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestBodySpec {
    /// Content type carrying the body.
    pub content_type: String,
    /// Registered component schema name referenced by the body.
    pub schema_name: String,
    /// Whether the body must be present.
    pub required: bool,
}

/// Projects the fields of `schema` into parameters at `location`.
///
/// `Secret` fields are skipped; every other field keeps its projected
/// schema (constraints included) and its presence becomes `required`.
#[must_use]
pub fn parameters_from_schema(
    schema: &SchemaDescriptor,
    location: ParameterLocation,
) -> Vec<OperationParameter> {
    schema
        .fields
        .iter()
        .filter(|field| !matches!(field.sensitivity, Sensitivity::Secret))
        .map(|field| OperationParameter {
            name: String::from(field.name),
            location,
            required: matches!(field.presence, Presence::Required),
            schema: project_field(field),
        })
        .collect()
}

/// Projects a neutral [`ParamKind`] into an `OpenAPI` 3.1 schema type.
#[must_use]
pub const fn project_param_kind(kind: ParamKind) -> &'static str {
    match kind {
        ParamKind::ParseInt | ParamKind::DefaultValue => "integer",
        ParamKind::ParseFloat => "number",
        ParamKind::ParseBool => "boolean",
        _ => "string",
    }
}

/// Renders parameters as an `OpenAPI` `parameters` array value.
pub(crate) fn render_parameters(parameters: &[OperationParameter]) -> JsonValue {
    let items = parameters
        .iter()
        .map(|parameter| {
            let mut object = BTreeMap::new();
            object.insert(String::from("name"), JsonValue::String(parameter.name.clone()));
            object.insert(
                String::from("in"),
                JsonValue::String(String::from(parameter.location.as_str())),
            );
            object.insert(String::from("required"), JsonValue::Bool(parameter.required));
            object.insert(String::from("schema"), parameter.schema.clone());
            JsonValue::Object(object)
        })
        .collect();
    JsonValue::Array(items)
}

/// Renders a request body as an `OpenAPI` `requestBody` object value.
pub(crate) fn render_request_body(body: &RequestBodySpec) -> JsonValue {
    let mut reference = BTreeMap::new();
    reference.insert(
        String::from("$ref"),
        JsonValue::String(alloc::format!("#/components/schemas/{}", body.schema_name)),
    );
    let mut media = BTreeMap::new();
    media.insert(String::from("schema"), JsonValue::Object(reference));
    let mut content = BTreeMap::new();
    content.insert(body.content_type.clone(), JsonValue::Object(media));
    let mut object = BTreeMap::new();
    object.insert(String::from("content"), JsonValue::Object(content));
    object.insert(String::from("required"), JsonValue::Bool(body.required));
    JsonValue::Object(object)
}

#[cfg(test)]
mod tests {
    use alloc::string::String;

    use orion_contracts::{
        ParamKind, Presence, PrimitiveKind, ProjectionRole, SchemaDescriptor, SchemaNode,
        Sensitivity, UnknownFieldsPolicy,
    };

    use super::{OperationParameter, ParameterLocation, RequestBodySpec, parameters_from_schema, project_param_kind};
    use crate::json::JsonValue;
    use crate::openapi::{OpenApiDocument, OperationSpec};

    static TEXT: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
    static COUNT: SchemaNode = SchemaNode::Primitive(PrimitiveKind::I32);

    #[test]
    fn schema_fields_project_to_parameters_without_secrets() {
        static FIELDS: &[orion_contracts::FieldDescriptor] = &[
            orion_contracts::FieldDescriptor {
                name: "q",
                alias: None,
                schema: &TEXT,
                presence: Presence::Required,
                sensitivity: Sensitivity::Normal,
                constraints: &[],
                default_value: None,
                min_role: ProjectionRole::Public,
            },
            orion_contracts::FieldDescriptor {
                name: "page",
                alias: None,
                schema: &COUNT,
                presence: Presence::Optional,
                sensitivity: Sensitivity::Normal,
                constraints: &[],
                default_value: None,
                min_role: ProjectionRole::Public,
            },
            orion_contracts::FieldDescriptor {
                name: "token",
                alias: None,
                schema: &TEXT,
                presence: Presence::Required,
                sensitivity: Sensitivity::Secret,
                constraints: &[],
                default_value: None,
                min_role: ProjectionRole::Public,
            },
        ];
        static SCHEMA: SchemaDescriptor = SchemaDescriptor {
            name: "Query",
            unknown_fields: UnknownFieldsPolicy::Reject,
            fields: FIELDS,
        };

        let parameters = parameters_from_schema(&SCHEMA, ParameterLocation::Query);
        assert_eq!(parameters.len(), 2, "secret field excluded: {parameters:?}");
        assert_eq!(parameters[0].name, "q", "first parameter kept in order");
        assert!(parameters[0].required, "required presence projects to required");
        assert_eq!(parameters[0].location.as_str(), "query", "location rendered");
        assert!(!parameters[1].required, "optional presence stays optional");
        assert_eq!(ParameterLocation::Path.as_str(), "path", "path location label");
        assert_eq!(ParameterLocation::Header.as_str(), "header", "header location label");
        assert_eq!(ParameterLocation::Cookie.as_str(), "cookie", "cookie location label");
    }

    #[test]
    fn operation_renders_parameters_body_and_success_schema() {
        let mut document = OpenApiDocument::new("Orders", "1.0.0");
        document.add_operation(
            "/orders",
            "POST",
            OperationSpec {
                summary: String::from("Create order"),
                status_codes: alloc::vec![201, 422],
                parameters: alloc::vec![OperationParameter {
                    name: String::from("dry_run"),
                    location: ParameterLocation::Query,
                    required: false,
                    schema: JsonValue::Object(alloc::collections::BTreeMap::from([(
                        String::from("type"),
                        JsonValue::String(String::from("boolean")),
                    )])),
                }],
                request_body: Some(RequestBodySpec {
                    content_type: String::from("application/json"),
                    schema_name: String::from("CreateOrder"),
                    required: true,
                }),
                response_schema: Some(String::from("OrderOut")),
                ..Default::default()
            },
        );
        let rendered = document.to_json().expect("openapi json");
        assert!(rendered.contains("\"parameters\""), "parameters rendered: {rendered}");
        assert!(rendered.contains("\"name\":\"dry_run\""), "parameter name: {rendered}");
        assert!(rendered.contains("\"in\":\"query\""), "parameter location: {rendered}");
        assert!(rendered.contains("\"requestBody\""), "request body rendered: {rendered}");
        assert!(
            rendered.contains("\"application/json\":{\"schema\":{\"$ref\":\"#/components/schemas/CreateOrder\"}}"),
            "body ref rendered: {rendered}"
        );
        assert!(
            rendered.contains("\"schema\":{\"$ref\":\"#/components/schemas/OrderOut\"}"),
            "success ref rendered: {rendered}"
        );
        assert!(
            rendered.contains("\"application/problem+json\":{\"schema\":{\"$ref\":\"#/components/schemas/ProblemDetails\"}}"),
            "problem ref kept on errors: {rendered}"
        );
    }

    #[test]
    fn all_param_kinds_project_to_schema_types() {
        assert_eq!(project_param_kind(ParamKind::ParseInt), "integer");
        assert_eq!(project_param_kind(ParamKind::ParseBool), "boolean");
        assert_eq!(project_param_kind(ParamKind::ParseUuid), "string");
        assert_eq!(project_param_kind(ParamKind::DefaultValue), "integer");
        assert_eq!(project_param_kind(ParamKind::Trim), "string");
    }
}
