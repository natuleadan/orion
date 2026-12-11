//! Derivation of the `OpenAPI` document from mux routes and route policies.
//!
//! The mux declares which `(method, path)` pairs are served; the route
//! table attaches schemas and auth modes per prefix group. Derivation
//! crosses both so the published document cannot drift from the wiring.

use orion_codec::{
    OpenApiDocument, OperationSpec, ParameterLocation, RequestBodySpec, SecurityScheme,
    parameters_from_schema,
};

use crate::route_policies::RouteTable;

/// Derives an `OpenAPI` document from `routes` and the policies in `table`.
///
/// For every route, the longest-prefix policy contributes query parameters,
/// the JSON or form request body, a success response schema, and security
/// schemes mapped from its auth modes (`bearer`, `api_key`, `mtls`); auth
/// modes without a closed scheme (`cookie`, `internal`) are omitted.
/// Status codes are `200`, plus `401` when a scheme applies and `422` when
/// any schema validates the exchange.
///
/// # Examples
///
/// ```
/// use orion_facade::openapi_derive::derive_openapi_document;
/// use orion_facade::route_policies::{RoutePolicy, RouteTable};
///
/// let table = RouteTable::new()
///     .group("api", RoutePolicy::new().with_auth_modes(&["bearer"]))
///     .route("/orders", "api");
/// let document =
///     derive_openapi_document("Orders", "1.0.0", &[("GET", "/orders")], &table);
/// let rendered = document.to_json().expect("document renders");
/// assert!(rendered.contains("BearerAuth"));
/// ```
#[must_use]
pub fn derive_openapi_document(
    title: impl Into<String>,
    version: impl Into<String>,
    routes: &[(&'static str, &'static str)],
    table: &RouteTable,
) -> OpenApiDocument {
    let mut document = OpenApiDocument::new(title, version);
    for &(method, path) in routes {
        let policy = table.policy_for(path).map(|(_, policy)| policy);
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
        if !security.is_empty() {
            status_codes.push(401);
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
        let parameters = policy
            .and_then(|policy| policy.query_schema)
            .map_or_else(Vec::new, |schema| parameters_from_schema(schema, ParameterLocation::Query));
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
            path,
            method,
            OperationSpec {
                summary: format!("{method} {path}"),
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
