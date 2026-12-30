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

/// `OAuth2` authorization-code flow endpoints and scope descriptions
/// carried by an [`crate::openapi::SecurityScheme::OAuth2`] entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OAuth2Flows {
    /// Authorization endpoint URL.
    pub authorization_url: &'static str,
    /// Token endpoint URL.
    pub token_url: &'static str,
    /// Scope name and description pairs.
    pub scopes: &'static [(&'static str, &'static str)],
}

/// Projects a security scheme into its exact `OpenAPI` definition.
pub(crate) fn security_scheme_definition(scheme: crate::openapi::SecurityScheme) -> JsonValue {
    use crate::openapi::SecurityScheme;
    let mut map = BTreeMap::new();
    let ty = match scheme {
        SecurityScheme::Bearer => {
            map.insert(String::from("scheme"), JsonValue::String(String::from("bearer")));
            map.insert(String::from("bearerFormat"), JsonValue::String(String::from("JWT")));
            "http"
        }
        SecurityScheme::ApiKey => {
            map.insert(String::from("in"), JsonValue::String(String::from("header")));
            map.insert(String::from("name"), JsonValue::String(String::from("X-API-Key")));
            "apiKey"
        }
        SecurityScheme::MutualTls => "mutualTLS",
        SecurityScheme::OAuth2(flows) => {
            let mut scopes = BTreeMap::new();
            for (scope_name, scope_description) in flows.scopes {
                scopes.insert(String::from(*scope_name), JsonValue::String(String::from(*scope_description)));
            }
            let mut flow = BTreeMap::new();
            flow.insert(String::from("authorizationUrl"), JsonValue::String(String::from(flows.authorization_url)));
            flow.insert(String::from("tokenUrl"), JsonValue::String(String::from(flows.token_url)));
            flow.insert(String::from("scopes"), JsonValue::Object(scopes));
            map.insert(String::from("flows"), JsonValue::Object(BTreeMap::from([(String::from("authorizationCode"), JsonValue::Object(flow))])));
            "oauth2"
        }
    };
    map.insert(String::from("type"), JsonValue::String(String::from(ty)));
    JsonValue::Object(map)
}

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
            name: if matches!(location, ParameterLocation::Header) {
                field.name.to_ascii_lowercase()
            } else {
                String::from(field.name)
            },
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

/// Detailed per-status `OpenAPI` response specification.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ResponseSpec {
    /// Human-readable description of this status response.
    pub description: String,
    /// Optional component schema name (`#/components/schemas/<name>`).
    pub schema_ref: Option<String>,
    /// Optional explicit example JSON payload.
    pub example: Option<JsonValue>,
    /// Optional media type override (defaults to `application/json` or `application/problem+json` for `>= 400`).
    pub media_type: Option<String>,
}

impl ResponseSpec {
    /// Builds a JSON response specification referencing a registered component schema.
    #[must_use]
    pub fn json(description: impl Into<String>, schema_ref: impl Into<String>) -> Self {
        Self {
            description: description.into(),
            schema_ref: Some(schema_ref.into()),
            example: None,
            media_type: None,
        }
    }
}

/// Builds the exact `Cache-Control` response headers object for a header value.
fn cache_headers(value: &str) -> JsonValue {
    let mut schema = BTreeMap::new();
    schema.insert(String::from("type"), JsonValue::String(String::from("string")));
    schema.insert(String::from("const"), JsonValue::String(String::from(value)));
    let mut header = BTreeMap::new();
    header.insert(String::from("schema"), JsonValue::Object(schema));
    let mut headers = BTreeMap::new();
    headers.insert(String::from("Cache-Control"), JsonValue::Object(header));
    JsonValue::Object(headers)
}

/// Renders merged `responses` from `status_codes` and explicit `custom` per-status definitions.
pub(crate) fn render_responses(
    status_codes: &[u16],
    custom: &BTreeMap<u16, ResponseSpec>,
    fallback_schema: Option<&str>,
    cache_value: &str,
) -> JsonValue {
    let mut codes: Vec<u16> = status_codes.to_vec();
    for &c in custom.keys() {
        if !codes.contains(&c) {
            codes.push(c);
        }
    }
    codes.sort_unstable();
    let mut responses = BTreeMap::new();
    for code in codes {
        let mut resp = BTreeMap::new();
        let spec = custom.get(&code);
        let desc = spec.map_or_else(
            || {
                if code >= 400 {
                    String::from("RFC 9457 problem response")
                } else {
                    String::from("OK")
                }
            },
            |s| s.description.clone(),
        );
        resp.insert(String::from("description"), JsonValue::String(desc));
        if !cache_value.is_empty() {
            resp.insert(String::from("headers"), cache_headers(cache_value));
        }
        let reference = spec.and_then(|s| s.schema_ref.as_deref()).or(
            if code >= 400 {
                Some("ProblemDetails")
            } else {
                fallback_schema
            },
        );
        let example = spec.and_then(|s| s.example.clone());
        if reference.is_some() || example.is_some() {
            let mut media = BTreeMap::new();
            if let Some(reference) = reference {
                let mut ref_obj = BTreeMap::new();
                ref_obj.insert(
                    String::from("$ref"),
                    JsonValue::String(alloc::format!("#/components/schemas/{reference}")),
                );
                media.insert(String::from("schema"), JsonValue::Object(ref_obj));
            }
            if let Some(ex) = example {
                media.insert(String::from("example"), ex);
            }
            let default_mt = if code >= 400 {
                "application/problem+json"
            } else {
                "application/json"
            };
            let mt = spec.and_then(|s| s.media_type.as_deref()).unwrap_or(default_mt);
            let mut content = BTreeMap::new();
            content.insert(String::from(mt), JsonValue::Object(media));
            resp.insert(String::from("content"), JsonValue::Object(content));
        }
        responses.insert(alloc::format!("{code}"), JsonValue::Object(resp));
    }
    JsonValue::Object(responses)
}

/// Recursively registers nested object [`SchemaDescriptor`]s referenced by `node`.
pub(crate) fn register_nested_schemas(
    node: &orion_contracts::SchemaNode,
    schemas: &mut BTreeMap<String, JsonValue>,
    project_desc: fn(&SchemaDescriptor) -> JsonValue,
) {
    use orion_contracts::SchemaNode;
    match *node {
        SchemaNode::Option(inner) | SchemaNode::Patch(inner) | SchemaNode::Sequence(inner) => {
            register_nested_schemas(inner, schemas, project_desc);
        }
        SchemaNode::Map(_, val) => register_nested_schemas(val, schemas, project_desc),
        SchemaNode::Object(desc) => {
            if !schemas.contains_key(desc.name) {
                schemas.insert(String::from(desc.name), project_desc(desc));
                for f in desc.fields {
                    register_nested_schemas(f.schema, schemas, project_desc);
                }
            }
        }
        SchemaNode::Enum(variants) => {
            for v in variants {
                if let Some(payload) = v.payload {
                    register_nested_schemas(payload, schemas, project_desc);
                }
            }
        }
        _ => {}
    }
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
