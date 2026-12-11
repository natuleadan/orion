//! `OpenAPI` 3.1 document builder with merged `PathItem`s, RFC 9457 `$ref` error schemas,
//! per-operation security schemes and deterministic `Cache-Control` TTL headers.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::error::CodecError;
use crate::json::{JsonValue, to_json_string};
use crate::openapi_params::{OperationParameter, RequestBodySpec};
pub use crate::openapi_params::project_param_kind;
use orion_contracts::{
    Constraint, FieldDescriptor, Presence, PrimitiveKind, SchemaDescriptor, SchemaNode,
    Sensitivity,
};

/// Security scheme identifiers available to `OpenAPI` operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(clippy::exhaustive_enums, reason = "closed authentication scheme ontology")]
pub enum SecurityScheme {
    /// HTTP bearer token carrying a JWT.
    Bearer,
    /// Key credential presented through a named header.
    ApiKey,
    /// Transport-layer client certificate authentication.
    MutualTls,
}

impl SecurityScheme {
    /// Returns the canonical `components.securitySchemes` key of this scheme.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Bearer => "BearerAuth",
            Self::ApiKey => "ApiKeyAuth",
            Self::MutualTls => "MutualTls",
        }
    }

    /// Projects this scheme into its exact `OpenAPI` 3.1 definition.
    fn definition(self) -> JsonValue {
        let mut map = BTreeMap::new();
        let ty = match self {
            Self::Bearer => {
                map.insert(String::from("scheme"), JsonValue::String(String::from("bearer")));
                map.insert(String::from("bearerFormat"), JsonValue::String(String::from("JWT")));
                "http"
            }
            Self::ApiKey => {
                map.insert(String::from("in"), JsonValue::String(String::from("header")));
                map.insert(String::from("name"), JsonValue::String(String::from("X-API-Key")));
                "apiKey"
            }
            Self::MutualTls => "mutualTLS",
        };
        map.insert(String::from("type"), JsonValue::String(String::from(ty)));
        JsonValue::Object(map)
    }
}

/// `OpenAPI` operation specification.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct OperationSpec {
    /// Operation summary.
    pub summary: String,
    /// HTTP status codes documented for this operation.
    pub status_codes: Vec<u16>,
    /// Security schemes required by this operation.
    pub security: Vec<SecurityScheme>,
    /// Public cache lifetime in seconds emitted as a `max-age` header.
    pub cache_control: Option<u64>,
    /// Parameters projected from the route query, header, or path schemas.
    pub parameters: Vec<OperationParameter>,
    /// Request body projected from the route body or form schema.
    pub request_body: Option<RequestBodySpec>,
    /// Registered component schema returned on success responses, if any.
    pub response_schema: Option<String>,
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

        let mut security_schemes = BTreeMap::new();
        let mut paths_obj = BTreeMap::new();
        for (path, methods) in &self.paths {
            let mut path_item = BTreeMap::new();
            for (method, spec) in methods {
                let mut op = BTreeMap::new();
                op.insert(String::from("summary"), JsonValue::String(spec.summary.clone()));
                if !spec.parameters.is_empty() {
                    op.insert(String::from("parameters"), crate::openapi_params::render_parameters(&spec.parameters));
                }
                if let Some(body) = &spec.request_body {
                    op.insert(String::from("requestBody"), crate::openapi_params::render_request_body(body));
                }
                let cache_value = match spec.cache_control {
                    Some(ttl) => alloc::format!("public, max-age={ttl}"),
                    None if spec.security.is_empty() => String::new(),
                    None => String::from("no-store"),
                };
                if !spec.security.is_empty() {
                    let mut requirement = BTreeMap::new();
                    for scheme in &spec.security {
                        let name = String::from(scheme.name());
                        security_schemes.insert(name.clone(), scheme.definition());
                        requirement.insert(name, JsonValue::Object(BTreeMap::new()));
                    }
                    op.insert(
                        String::from("security"),
                        JsonValue::Array(alloc::vec![JsonValue::Object(requirement)]),
                    );
                }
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
                    if !cache_value.is_empty() {
                        resp.insert(String::from("headers"), cache_headers(&cache_value));
                    }
                    let reference = if code >= 400 { Some("ProblemDetails") } else { spec.response_schema.as_deref() };
                    if let Some(reference) = reference {
                        let mut ref_obj = BTreeMap::new();
                        ref_obj.insert(
                            String::from("$ref"),
                            JsonValue::String(alloc::format!("#/components/schemas/{reference}")),
                        );
                        let mut media = BTreeMap::new();
                        media.insert(String::from("schema"), JsonValue::Object(ref_obj));
                        let mut content = BTreeMap::new();
                        let media_type = if code >= 400 { "application/problem+json" } else { "application/json" };
                        content.insert(String::from(media_type), JsonValue::Object(media));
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
        let fields: BTreeMap<String, JsonValue> = [("type", "string"), ("title", "string"), ("status", "integer"), ("detail", "string"), ("code", "string"), ("request_id", "string"), ("timestamp_ms", "integer")].into_iter().map(|(name, kind)| (String::from(name), JsonValue::Object(BTreeMap::from([(String::from("type"), JsonValue::String(String::from(kind)))])))).collect();
        problem.insert(String::from("properties"), JsonValue::Object(fields));
        problem.insert(String::from("required"), JsonValue::Array(alloc::vec![JsonValue::String(String::from("title")), JsonValue::String(String::from("status")), JsonValue::String(String::from("detail"))]));
        schemas.insert(String::from("ProblemDetails"), JsonValue::Object(problem));
        let mut components = BTreeMap::new();
        components.insert(String::from("schemas"), JsonValue::Object(schemas));
        if !security_schemes.is_empty() {
            components.insert(String::from("securitySchemes"), JsonValue::Object(security_schemes));
        }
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

pub(crate) fn project_field(field: &FieldDescriptor) -> JsonValue {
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

#[cfg(test)]
mod param_kind_tests {
    use orion_contracts::{SchemaNode, VariantDescriptor};

    use super::{JsonValue, project_node};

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

#[cfg(test)]
mod openapi_metadata_tests {
    use alloc::collections::BTreeMap;
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;

    use super::{JsonValue, OpenApiDocument, OperationSpec, SecurityScheme};
    use crate::json::parse_json;

    fn as_object<'a>(value: &'a JsonValue, label: &str) -> &'a BTreeMap<String, JsonValue> {
        match value {
            JsonValue::Object(map) => map,
            _ => panic!("{label} must be a JSON object"),
        }
    }

    fn sample_document() -> OpenApiDocument {
        let mut doc = OpenApiDocument::new("Orion", "0.2.0");
        doc.add_operation(
            "/items",
            "GET",
            OperationSpec {
                summary: String::from("List items"),
                status_codes: vec![200],
                security: vec![SecurityScheme::Bearer],
                cache_control: Some(60),
                ..Default::default()
            },
        );
        doc.add_operation(
            "/items",
            "POST",
            OperationSpec {
                summary: String::from("Create item"),
                status_codes: vec![201, 400],
                security: vec![SecurityScheme::ApiKey],
                cache_control: Some(10),
                ..Default::default()
            },
        );
        doc.add_operation(
            "/health",
            "GET",
            OperationSpec {
                summary: String::from("Health probe"),
                status_codes: vec![200],
                security: Vec::new(),
                cache_control: None,
                ..Default::default()
            },
        );
        doc
    }

    fn cache_value(op: &BTreeMap<String, JsonValue>, code: &str) -> String {
        let responses = as_object(op.get("responses").expect("responses"), "responses");
        let response = as_object(responses.get(code).expect(code), "response");
        let headers = as_object(response.get("headers").expect("headers"), "headers");
        let header = as_object(headers.get("Cache-Control").expect("Cache-Control"), "header");
        let schema = as_object(header.get("schema").expect("schema"), "schema");
        match schema.get("const").expect("const") {
            JsonValue::String(value) => value.clone(),
            _ => panic!("const must be a string"),
        }
    }

    #[test]
    fn emits_exact_cache_ttl_and_security_per_operation() {
        let rendered = sample_document().to_json().expect("openapi json");
        let parsed = parse_json(&rendered).expect("parse openapi");
        let root = as_object(&parsed, "root");
        let paths = as_object(root.get("paths").expect("paths"), "paths");
        let items = as_object(paths.get("/items").expect("items"), "items");
        let get = as_object(items.get("get").expect("get"), "get");
        let post = as_object(items.get("post").expect("post"), "post");
        let health = as_object(paths.get("/health").expect("health"), "health");
        let health_get = as_object(health.get("get").expect("health get"), "health get");

        let JsonValue::Array(get_security) = get.get("security").expect("get security") else {
            panic!("get security must be an array")
        };
        assert!(matches!(get_security.as_slice(), [JsonValue::Object(req)] if req.contains_key("BearerAuth")), "get must require bearer only");
        let JsonValue::Array(post_security) = post.get("security").expect("post security") else {
            panic!("post security must be an array")
        };
        assert!(matches!(post_security.as_slice(), [JsonValue::Object(req)] if req.contains_key("ApiKeyAuth")), "post must require api key only");
        assert!(health_get.get("security").is_none(), "health must omit security");

        assert_eq!(cache_value(get, "200"), "public, max-age=60");
        assert_eq!(cache_value(post, "201"), "public, max-age=10");
        assert_eq!(cache_value(post, "400"), "public, max-age=10");
        let health_responses = as_object(health_get.get("responses").expect("health responses"), "responses");
        let health_ok = as_object(health_responses.get("200").expect("health 200"), "health 200");
        assert!(health_ok.get("headers").is_none(), "unsecured health response must omit Cache-Control");

        let components = as_object(root.get("components").expect("components"), "components");
        let schemes = as_object(components.get("securitySchemes").expect("schemes"), "schemes");
        assert_eq!(schemes.len(), 2, "only referenced schemes are emitted");
        let bearer = as_object(schemes.get("BearerAuth").expect("bearer"), "bearer");
        assert!(matches!(bearer.get("type"), Some(JsonValue::String(v)) if v == "http"));
        assert!(matches!(bearer.get("scheme"), Some(JsonValue::String(v)) if v == "bearer"));
        assert!(matches!(bearer.get("bearerFormat"), Some(JsonValue::String(v)) if v == "JWT"));
        let api_key = as_object(schemes.get("ApiKeyAuth").expect("api key"), "api key");
        assert!(matches!(api_key.get("type"), Some(JsonValue::String(v)) if v == "apiKey"));
        assert!(matches!(api_key.get("in"), Some(JsonValue::String(v)) if v == "header"));
        assert!(matches!(api_key.get("name"), Some(JsonValue::String(v)) if v == "X-API-Key"));
        assert!(!schemes.contains_key("MutualTls"), "unreferenced scheme must be absent");
        assert!(rendered.contains("\"request_id\""), "problem schema describes request_id: {rendered}");
        assert!(rendered.contains("\"timestamp_ms\""), "problem schema describes timestamp_ms: {rendered}");
    }

    #[test]
    fn rendering_is_deterministic_and_composes_mutators() {
        let first = sample_document().to_json().expect("first render");
        let second = sample_document().to_json().expect("second render");
        assert_eq!(first, second, "rendering must be deterministic");
        let parsed = parse_json(&first).expect("parse openapi");
        let root = as_object(&parsed, "root");
        let paths = as_object(root.get("paths").expect("paths"), "paths");
        let items = as_object(paths.get("/items").expect("items"), "items");
        assert!(items.get("get").is_some(), "GET mutator must survive composition");
        assert!(items.get("post").is_some(), "POST mutator must survive composition");
    }
}
