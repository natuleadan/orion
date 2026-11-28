//! `OpenAPI` 3.1 document builder with merged `PathItem`s and RFC 9457 `$ref` error schemas.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::error::CodecError;
use crate::json::{JsonValue, to_json_string};

/// `OpenAPI` operation specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationSpec {
    /// Operation summary.
    pub summary: String,
    /// HTTP status codes documented for this operation.
    pub status_codes: Vec<u16>,
}

/// `OpenAPI` 3.1 specification builder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenApiDocument {
    title: String,
    version: String,
    paths: BTreeMap<String, BTreeMap<String, OperationSpec>>,
}

impl OpenApiDocument {
    /// Creates a new [`OpenApiDocument`].
    pub fn new(title: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            version: version.into(),
            paths: BTreeMap::new(),
        }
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

        let mut schemas = BTreeMap::new();
        let mut problem = BTreeMap::new();
        problem.insert(String::from("type"), JsonValue::String(String::from("object")));
        schemas.insert(String::from("ProblemDetails"), JsonValue::Object(problem));
        let mut components = BTreeMap::new();
        components.insert(String::from("schemas"), JsonValue::Object(schemas));
        root.insert(String::from("components"), JsonValue::Object(components));

        to_json_string(&JsonValue::Object(root))
    }
}
