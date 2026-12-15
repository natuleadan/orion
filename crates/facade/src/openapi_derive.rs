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

use crate::route_policies::RouteTable;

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
    let mut document = OpenApiDocument::new(title, version);
    for &(method, raw_path) in routes {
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
                    _ => None,
                };
                if let Some(scheme) = scheme {
                    if !schemes.contains(&scheme) {
                        schemes.push(scheme);
                    }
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
