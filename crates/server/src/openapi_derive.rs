//! Derivation of the `OpenAPI` document from mux routes and route policies.
//!
//! The mux declares which `(method, path)` pairs are served; the route
//! table attaches schemas and auth modes per prefix group. Derivation
//! crosses both so the published document cannot drift from the wiring.

use std::collections::BTreeMap;

use orion_codec::json::JsonValue;
use orion_codec::openapi_params::OperationParameter;
use orion_codec::{
    OpenApiDocument, OperationSpec, ParameterLocation, RequestBodySpec, SecurityScheme,
    parameters_from_schema,
};

use crate::openapi_adapter::{OpenApiAdapter, ReferenceUiConfig};
use crate::route_policies::RouteTable;

/// Which documentation UI a derived adapter serves.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum OpenApiUi {
    /// Built-in neutral page (no external assets).
    Neutral,
    /// Self-contained interactive reference UI.
    Reference(ReferenceUiConfig),
    /// Consumer-supplied HTML served verbatim at the UI path.
    Consumer(String),
}

impl OpenApiUi {
    pub(crate) fn build(self, document: &orion_codec::OpenApiDocument) -> Result<OpenApiAdapter, orion_codec::CodecError> {
        match self {
            Self::Neutral => OpenApiAdapter::try_with_neutral_ui(document),
            Self::Reference(config) => OpenApiAdapter::try_with_reference_ui_config(document, &config),
            Self::Consumer(html) => OpenApiAdapter::try_new(document, html),
        }
    }
}

/// Pending derived-document configuration consumed at `AppBuilder::build`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct OpenApiDerivedConfig {
    /// Document title.
    pub title: String,
    /// Document version.
    pub version: String,
    /// Route policy table the derivation reads schemas and auth modes from.
    pub table: crate::route_policies::RouteTable,
    /// Path prefixes (segment-boundary) excluded from the document.
    pub hidden_prefixes: Vec<String>,
    /// Documentation UI to serve.
    pub ui: OpenApiUi,
}



fn extract_path_params(pattern: &str) -> (String, Vec<OperationParameter>) {
    let mut normalized_segments = Vec::new();
    let mut params = Vec::new();
    let string_schema =
        JsonValue::Object(BTreeMap::from([(String::from("type"), JsonValue::String(String::from("string")))]));
    for segment in pattern.split('/') {
        if let Some(name) = segment.strip_prefix(':') {
            normalized_segments.push(format!("{{{name}}}"));
            params.push(OperationParameter {
                name: String::from(name),
                location: ParameterLocation::Path,
                required: true,
                schema: string_schema.clone(),
            });
        } else if let Some(name) = segment.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            normalized_segments.push(String::from(segment));
            params.push(OperationParameter {
                name: String::from(name),
                location: ParameterLocation::Path,
                required: true,
                schema: string_schema.clone(),
            });
        } else {
            normalized_segments.push(String::from(segment));
        }
    }
    (normalized_segments.join("/"), params)
}

fn infer_tag(path: &str, group_name: Option<&str>) -> String {
    if let Some(g) = group_name {
        let trimmed = g.trim();
        if !trimmed.is_empty() && trimmed != "default" {
            let mut chars = trimmed.chars();
            if let Some(first) = chars.next() {
                return format!("{}{}", first.to_uppercase(), chars.as_str());
            }
        }
    }
    let seg = path
        .split('/')
        .find(|s| !s.is_empty() && !matches!(*s, "v1" | "v2" | "api") && !s.starts_with('{') && !s.starts_with(':'))
        .unwrap_or("General");
    let mut chars = seg.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
        None => String::from("General"),
    }
}

fn register_policy_schemas(document: &mut OpenApiDocument, policy: &crate::route_policies::RoutePolicy) {
    if let Some(schema) = policy.body_schema {
        document.register_schema(schema);
    }
    if let Some(schema) = policy.form_schema {
        document.register_schema(schema);
    }
    if let Some(schema) = policy.output_schema {
        document.register_schema(schema);
    }
}

/// Derives an `OpenAPI` document from `routes` and the policies in `table`.
#[must_use]
pub fn derive_openapi_document(
    title: impl Into<String>,
    version: impl Into<String>,
    routes: &[(&'static str, &'static str)],
    table: &RouteTable,
) -> OpenApiDocument {
    derive_openapi_document_filtered(title, version, routes, table, &[])
}

/// Like [`derive_openapi_document`], excluding routes under any
/// `hidden_prefixes` entry (segment-boundary match on the raw path).
/// Filtering happens before any schema registration, so hidden routes
/// contribute nothing to the document.
#[must_use]
pub fn derive_openapi_document_filtered(
    title: impl Into<String>,
    version: impl Into<String>,
    routes: &[(&'static str, &'static str)],
    table: &RouteTable,
    hidden_prefixes: &[&str],
) -> OpenApiDocument {
    let mut document = OpenApiDocument::new(title, version);
    for &(method, raw_path) in routes {
        if hidden_prefixes
            .iter()
            .any(|prefix| orion_runtime::skip_prefix_matches(prefix, raw_path))
        {
            continue;
        }
        let (path, path_params) = extract_path_params(raw_path);
        let matched = table
            .policy_for(raw_path)
            .or_else(|| table.policy_for(&path));
        let group_name = matched.map(|(g, _)| g);
        let policy = matched.map(|(_, policy)| policy);
        let tag = infer_tag(&path, group_name);
        let security = policy.map_or_else(Vec::new, |policy| {
            let mut schemes: Vec<SecurityScheme> = Vec::new();
            for mode in &policy.auth_modes {
                let scheme = match mode.as_str() {
                    "bearer" => Some(SecurityScheme::Bearer),
                    "api_key" => Some(SecurityScheme::ApiKey),
                    "mtls" | "mutual_tls" => Some(SecurityScheme::MutualTls),
                    // Derived tags carry no endpoints; documents needing real
                    // flows construct SecurityScheme::OAuth2 explicitly.
                    "oauth2" => Some(SecurityScheme::OAuth2(orion_codec::OAuth2Flows { authorization_url: "", token_url: "", scopes: &[] })),
                    _ => None,
                };
                if let Some(scheme) = scheme && !schemes.contains(&scheme) {
                    schemes.push(scheme);
                }
            }
            schemes
        });
        let mut status_codes = vec![200];
        if method.eq_ignore_ascii_case("POST") {
            status_codes.push(201);
        }
        if method.eq_ignore_ascii_case("DELETE") {
            status_codes.push(204);
        }
        if !security.is_empty() {
            status_codes.push(401);
        }
        if !path_params.is_empty() {
            status_codes.push(404);
        }
        let has_schemas = policy.is_some_and(|policy| {
            policy.query_schema.is_some()
                || policy.body_schema.is_some()
                || policy.form_schema.is_some()
                || policy.output_schema.is_some()
        });
        if has_schemas {
            status_codes.push(422);
        }
        if let Some(policy) = policy {
            register_policy_schemas(&mut document, policy);
        }
        let mut parameters = path_params;
        if let Some(query_schema) = policy.and_then(|policy| policy.query_schema) {
            parameters.extend(parameters_from_schema(query_schema, ParameterLocation::Query));
        }
        let request_body = policy.and_then(|policy| {
            if let Some(schema) = policy.body_schema {
                Some(RequestBodySpec {
                    content_type: String::from("application/json"),
                    schema_name: String::from(schema.name),
                    required: true,
                })
            } else {
                policy.form_schema.map(|schema| RequestBodySpec {
                    content_type: String::from("application/x-www-form-urlencoded"),
                    schema_name: String::from(schema.name),
                    required: true,
                })
            }
        });
        document.add_operation(
            &path,
            method,
            OperationSpec {
                tags: vec![tag],
                summary: format!("{method} {path}"),
                operation_id: Some(format!(
                    "{}_{}",
                    method.to_ascii_lowercase(),
                    path.trim_matches('/').replace(['/', '{', '}', ':'], "_")
                )),
                status_codes,
                security,
                parameters,
                request_body,
                response_schema: policy
                    .and_then(|policy| policy.output_schema)
                    .map(|schema| String::from(schema.name)),
                ..Default::default()
            },
        );
    }
    document
}

/// Builds a derived adapter from the mux's current route inventory and a
/// pending builder config. Called at `AppBuilder::build` **before** the
/// adapter is registered, so the document never contains itself.
///
/// # Errors
///
/// Returns [`DomainError`](orion_contracts::DomainError) when the derived
/// document cannot be rendered.
pub(crate) fn build_derived_adapter(
    mux: &orion_mux::mux::ProtocolMux,
    config: &crate::openapi_adapter::OpenApiDerivedConfig,
) -> Result<crate::openapi_adapter::OpenApiAdapter, orion_contracts::DomainError> {
    let routes = mux.routes_metadata();
    let hidden: Vec<&str> = config.hidden_prefixes.iter().map(String::as_str).collect();
    let document = derive_openapi_document_filtered(
        config.title.clone(),
        config.version.clone(),
        &routes,
        &config.table,
        &hidden,
    );
    Ok(config.ui.clone().build(&document)?)
}
