//! Application, artifact, and ready-resource template rendering.

use crate::render::to_pascal_case;

#[path = "render_ready.rs"]
mod ready;

use ready::{
    AUTH_DTO_RS, AUTH_ACCESS_GUARD_RS, AUTH_MOD_RS, AUTH_SERVICE_RS, MAIL_DISPATCH_RS, MAIL_DELIVERY_RS,
    FILE_UPLOAD_MOD_RS, FILE_UPLOAD_SERVICE_RS, STORAGE_CLOUD_RS, STORAGE_LOCAL_RS,
    STORAGE_MOD_RS,
};
use crate::{
    AppSpec, GENERATED_FILE_MARKER, ScaffoldKind, GenError, GeneratedFile, MAX_GENERATED_LINES,
    ScaffoldBundleKind, validate_domain_name,
};

fn enforce_limit(files: &[GeneratedFile], max_lines: usize) -> Result<(), GenError> {
    for file in files {
        let lines = file.content.lines().count();
        if lines > max_lines {
            return Err(GenError::LineLimitExceeded {
                file: file.file_name,
                lines,
                max: max_lines,
            });
        }
    }
    Ok(())
}

fn with_marker(files: Vec<GeneratedFile>) -> Vec<GeneratedFile> {
    files
        .into_iter()
        .map(|file| {
            if std::path::Path::new(file.file_name).extension() == Some(std::ffi::OsStr::new("rs")) {
                GeneratedFile {
                    file_name: file.file_name,
                    content: format!("{GENERATED_FILE_MARKER}\n{}", file.content),
                }
            } else {
                file
            }
        })
        .collect()
}

fn fill(template: &str, snake: &str, pascal: &str) -> String {
    template.replace("__SNAKE__", snake).replace("__PASCAL__", pascal)
}

/// Renders a complete single-service application scaffold.
///
/// # Errors
/// Returns [`GenError`] if the app name is invalid or a file exceeds `max_lines`.
///
/// # Examples
///
/// ```
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use orion_gen::{AppSpec, render_app};
///
/// let files = render_app(&AppSpec::new("shop"))?;
/// assert!(files.iter().any(|f| f.file_name == "Cargo.toml"));
/// # Ok(())
/// # }
/// ```
pub fn render_app_with_limit(spec: &AppSpec, max_lines: usize) -> Result<Vec<GeneratedFile>, GenError> {
    validate_domain_name(&spec.name)?;
    let snake = &spec.name;
    let pascal = to_pascal_case(snake);
    let files = vec![
        GeneratedFile {
            file_name: "Cargo.toml",
            content: fill(APP_CARGO_TOML, snake, &pascal),
        },
        GeneratedFile {
            file_name: "src/main.rs",
            content: fill(APP_MAIN_RS, snake, &pascal),
        },
        GeneratedFile {
            file_name: "src/lib.rs",
            content: fill(APP_LIB_RS, snake, &pascal),
        },
        GeneratedFile {
            file_name: "src/app.rs",
            content: fill(APP_APP_RS, snake, &pascal),
        },
        GeneratedFile {
            file_name: "README.md",
            content: fill(APP_README_MD, snake, &pascal),
        },
    ];
    let files = with_marker(files);
    enforce_limit(&files, max_lines)?;
    Ok(files)
}

/// Renders a complete single-service application scaffold using [`MAX_GENERATED_LINES`].
///
/// # Errors
/// Returns [`GenError`] if the app name is invalid or a file exceeds the global ceiling.
pub fn render_app(spec: &AppSpec) -> Result<Vec<GeneratedFile>, GenError> {
    render_app_with_limit(spec, MAX_GENERATED_LINES)
}

/// Renders one standalone artifact file for `kind` and `name`.
///
/// # Errors
/// Returns [`GenError`] if the name is invalid or the file exceeds `max_lines`.
pub fn render_artifact_with_limit(
    kind: ScaffoldKind,
    name: &str,
    max_lines: usize,
) -> Result<GeneratedFile, GenError> {
    validate_domain_name(name)?;
    let pascal = to_pascal_case(name);
    let template = match kind {
        ScaffoldKind::Controller => HANDLER_TEMPLATE,
        ScaffoldKind::Service => SERVICE_TEMPLATE,
        ScaffoldKind::Guard => ACCESS_GUARD_TEMPLATE,
        ScaffoldKind::Filter => ERROR_RECOVERY_TEMPLATE,
        ScaffoldKind::Pipe => VALUE_TRANSFORM_TEMPLATE,
        ScaffoldKind::Middleware => INTERCEPTOR_TEMPLATE,
        ScaffoldKind::Provider => SERVICE_PROVIDER_TEMPLATE,
        ScaffoldKind::Decorator => PARAM_ATTRIBUTE_TEMPLATE,
        ScaffoldKind::Module => MODULE_TEMPLATE,
    };
    let file = GeneratedFile {
        file_name: kind.file_name(),
        content: format!("{GENERATED_FILE_MARKER}\n{}", fill(template, name, &pascal)),
    };
    enforce_limit(std::slice::from_ref(&file), max_lines)?;
    Ok(file)
}

/// Renders one standalone artifact file using [`MAX_GENERATED_LINES`].
///
/// # Errors
/// Returns [`GenError`] if the name is invalid or the file exceeds the global ceiling.
pub fn render_artifact(kind: ScaffoldKind, name: &str) -> Result<GeneratedFile, GenError> {
    render_artifact_with_limit(kind, name, MAX_GENERATED_LINES)
}

/// Renders a production-ready resource module tree.
///
/// # Errors
/// Returns [`GenError`] if a rendered file exceeds `max_lines`.
pub fn render_ready_resource_with_limit(
    kind: ScaffoldBundleKind,
    max_lines: usize,
) -> Result<Vec<GeneratedFile>, GenError> {
    let files: Vec<GeneratedFile> = match kind {
        ScaffoldBundleKind::Auth => vec![
            GeneratedFile { file_name: "mod.rs", content: AUTH_MOD_RS.to_owned() },
            GeneratedFile { file_name: "service.rs", content: AUTH_SERVICE_RS.to_owned() },
            GeneratedFile { file_name: "guard.rs", content: AUTH_ACCESS_GUARD_RS.to_owned() },
            GeneratedFile { file_name: "dto.rs", content: AUTH_DTO_RS.to_owned() },
        ],
        ScaffoldBundleKind::FileUpload => vec![
            GeneratedFile { file_name: "mod.rs", content: FILE_UPLOAD_MOD_RS.to_owned() },
            GeneratedFile { file_name: "service.rs", content: FILE_UPLOAD_SERVICE_RS.to_owned() },
            GeneratedFile { file_name: "storage/mod.rs", content: STORAGE_MOD_RS.to_owned() },
            GeneratedFile { file_name: "storage/local.rs", content: STORAGE_LOCAL_RS.to_owned() },
            GeneratedFile { file_name: "storage/cloud.rs", content: STORAGE_CLOUD_RS.to_owned() },
        ],
        ScaffoldBundleKind::Email => vec![
            GeneratedFile { file_name: "mod.rs", content: MAIL_DISPATCH_RS.to_owned() },
            GeneratedFile { file_name: "service.rs", content: MAIL_DELIVERY_RS.to_owned() },
        ],
    };
    let files = with_marker(files);
    enforce_limit(&files, max_lines)?;
    Ok(files)
}

/// Renders a production-ready resource tree using [`MAX_GENERATED_LINES`].
///
/// # Errors
/// Returns [`GenError`] if a rendered file exceeds the global ceiling.
pub fn render_ready_resource(kind: ScaffoldBundleKind) -> Result<Vec<GeneratedFile>, GenError> {
    render_ready_resource_with_limit(kind, MAX_GENERATED_LINES)
}

const APP_CARGO_TOML: &str = r#"[package]
name = "__SNAKE__"
version = "0.1.0"
edition = "2024"
rust-version = "1.85"
publish = false

[dependencies]
orion-contracts = { version = "0.2" }
orion-facade = { version = "0.2", features = ["rest", "resilience"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
"#;

const APP_MAIN_RS: &str = r#"#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr: std::net::SocketAddr = "127.0.0.1:3000".parse()?;
    let app = __SNAKE__::app::build_app(addr)?;
    app.run().await?;
    Ok(())
}
"#;

const APP_LIB_RS: &str = "pub mod app;\n";

const APP_APP_RS: &str = r"//! Application composition for `__SNAKE__`.

use std::net::SocketAddr;
use std::sync::Arc;

use orion_contracts::{
    BoxFuture, CallContext, DomainError, OperationCall, OperationInvoker, OperationOutput,
};
use orion_facade::App;
use orion_facade::builder::AppBuilder;
use orion_facade::server_config::BindAddress;

/// Echo invoker returning the request payload unchanged (starting point).
#[derive(Debug, Default)]
struct Echo;

impl OperationInvoker for Echo {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            Ok(OperationOutput { status: 200, payload: call.payload, metadata: Default::default() })
        })
    }
}

/// Builds the `__SNAKE__` application bound to `bind`.
pub fn build_app(bind: SocketAddr) -> Result<App, DomainError> {
    AppBuilder::default()
        .with_bind(BindAddress::Tcp(bind))
        .with_invoker(Arc::new(Echo))
        .build()
}
";

const APP_README_MD: &str = r"# __SNAKE__

Generated by `orion-gen`. Edit `src/app.rs` to wire real invokers,
policies, and observability; run with `cargo run` and probe
`GET /` on `127.0.0.1:3000`.
";

const HANDLER_TEMPLATE: &str = r#"//! Controller artifact for `__SNAKE__`.

/// Canonical base route for `__PASCAL__`.
pub const ROUTE_PREFIX: &str = "/__SNAKE__";

/// Returns the registered route prefix.
#[must_use]
pub const fn route_prefix() -> &'static str {
    ROUTE_PREFIX
}
"#;

const SERVICE_TEMPLATE: &str = r"//! Service artifact for `__SNAKE__`.

/// Application service for `__PASCAL__`.
#[derive(Debug, Clone)]
pub struct __PASCAL__Service {
    label: String,
}

impl __PASCAL__Service {
    /// Creates a service carrying `label`.
    pub fn new(label: impl Into<String>) -> Self {
        Self { label: label.into() }
    }

    /// Returns the service label.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }
}
";

const ACCESS_GUARD_TEMPLATE: &str = r"//! Guard artifact for `__SNAKE__`.
//!
//! Starting point only: register through the pipeline's named-guard
//! registry (`with_named_guard`) from your composition root.

use orion_contracts::DomainError;

/// Named guard for `__PASCAL__` (allow-all starting point).
#[derive(Debug, Default)]
pub struct __PASCAL__AccessGuard;

impl __PASCAL__AccessGuard {
    /// Creates the guard.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Allows every call until real authorization is wired in.
    pub fn authorize(&self, _subject: Option<&str>, _permission: &str) -> Result<(), DomainError> {
        Ok(())
    }
}
";

const ERROR_RECOVERY_TEMPLATE: &str = r"//! Exception-filter artifact for `__SNAKE__`.
//!
//! Starting point only: implement `orion_facade::ErrorRecoverer`
//! (`filter` returning `Option<OperationOutput>`) and register the
//! filter with the pipeline from your composition root.

use orion_contracts::DomainError;

/// Exception filter for `__PASCAL__` (passes errors through by default).
#[derive(Debug, Default)]
pub struct __PASCAL__ErrorRecovery;

impl __PASCAL__ErrorRecovery {
    /// Creates the filter.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Returns `None` until real recovery policy is wired in.
    pub fn recover(&self, _error: &DomainError) -> Option<orion_contracts::OperationOutput> {
        None
    }
}
";

const VALUE_TRANSFORM_TEMPLATE: &str = r#"//! Parameter pipe artifact for `__SNAKE__`.

use orion_contracts::{DomainError, ErrorKind};

/// Parameter pipe for `__PASCAL__`: trims and rejects empty input.
#[derive(Debug, Default)]
pub struct __PASCAL__ValueTransform;

impl __PASCAL__ValueTransform {
    /// Creates the pipe.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Trims `raw` and rejects empty results.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`InvalidInput`) when the trimmed value is empty.
    pub fn parse(&self, raw: &str) -> Result<String, DomainError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(DomainError::new(ErrorKind::InvalidInput, "PIPE_EMPTY", "empty parameter"));
        }
        Ok(trimmed.to_owned())
    }
}
"#;

const INTERCEPTOR_TEMPLATE: &str = r"//! Middleware artifact for `__SNAKE__`.
//!
//! Starting point only: implement `orion_facade::InvocationInterceptor`
//! (`before`/`after` phases) and register it with the pipeline from
//! your composition root.

use orion_contracts::DomainError;

/// Middleware for `__PASCAL__` (pass-through starting point).
#[derive(Debug, Default)]
pub struct __PASCAL__Interceptor;

impl __PASCAL__Interceptor {
    /// Creates the middleware.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Runs the pre-handler phase; allows the call by default.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] to abort the call with that outcome.
    pub fn before(&self) -> Result<(), DomainError> {
        Ok(())
    }
}
";

const SERVICE_PROVIDER_TEMPLATE: &str = r"//! Provider artifact for `__SNAKE__`.

/// Provider for `__PASCAL__` carrying one configured value.
#[derive(Debug, Clone)]
pub struct __PASCAL__ServiceProvider {
    value: String,
}

impl __PASCAL__ServiceProvider {
    /// Creates a provider carrying `value`.
    pub fn new(value: impl Into<String>) -> Self {
        Self { value: value.into() }
    }

    /// Returns the configured value.
    #[must_use]
    pub fn get(&self) -> &str {
        &self.value
    }
}
";

const PARAM_ATTRIBUTE_TEMPLATE: &str = r#"//! Parameter decorator artifact for `__SNAKE__`.

/// Decorator for `__PASCAL__` prefixing values with its label.
#[derive(Debug, Clone, Copy)]
pub struct __PASCAL__ParamAttribute {
    label: &'static str,
}

impl __PASCAL__ParamAttribute {
    /// Creates a decorator with `label`.
    #[must_use]
    pub const fn new(label: &'static str) -> Self {
        Self { label }
    }

    /// Decorates `value` as `label:value`.
    #[must_use]
    pub fn decorate(&self, value: &str) -> String {
        format!("{}:{value}", self.label)
    }
}
"#;

const MODULE_TEMPLATE: &str = r#"//! Module artifact for `__SNAKE__`.

/// Module descriptor name for `__PASCAL__`.
pub const MODULE_NAME: &str = "__SNAKE__";

/// Returns the module descriptor name.
#[must_use]
pub const fn module_name() -> &'static str {
    MODULE_NAME
}
"#;

