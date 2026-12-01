//! Output formatters for CLI inspection commands with safe JSON/DOT/proto escaping.

use std::collections::BTreeMap;
use std::fmt;
use std::fmt::Write as _;
use std::io::{self, Write};

use crate::OutputFormat;
use crate::redact::redact_secret_literals;
use crate::render_dot::{render_openapi_dot, render_routes_dot};

/// Route descriptor used by `routes`, `openapi`, `proto`, and `doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteEntry {
    /// HTTP or RPC method.
    pub method: String,
    /// Route path.
    pub path: String,
    /// Explicit auth posture (`Some("Auth")` or `Some("AllowAnonymous")`).
    pub auth_posture: Option<String>,
}

/// Module dependency node used by `graph`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleNode {
    /// Module name.
    pub name: String,
    /// Downstream module dependencies.
    pub deps: Vec<String>,
}

/// Diagnostic finding emitted by `doctor`.
#[derive(Clone, PartialEq, Eq)]
pub struct DoctorFinding {
    /// Affected route label.
    pub route: String,
    /// Diagnostic explanation.
    pub message: String,
}

impl fmt::Debug for DoctorFinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DoctorFinding")
            .field("route", &redact_secret_literals(&self.route))
            .field("message", &redact_secret_literals(&self.message))
            .finish()
    }
}

/// Escapes a string for safe embedding inside a JSON string literal.
#[must_use]
pub fn escape_json_str(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}

fn escape_dot_str(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace(['\r', '\n'], " ")
}

fn sanitize_comment(raw: &str) -> String {
    raw.replace(['\r', '\n'], " ")
}

/// Renders routes in the requested output format.
///
/// # Errors
/// Returns an I/O error if writing fails.
pub fn render_routes<W: Write>(
    routes: &[RouteEntry],
    format: OutputFormat,
    writer: &mut W,
) -> io::Result<()> {
    match format {
        OutputFormat::Json => {
            write!(writer, "[")?;
            for (idx, r) in routes.iter().enumerate() {
                if idx > 0 {
                    write!(writer, ",")?;
                }
                let auth = escape_json_str(r.auth_posture.as_deref().unwrap_or("unspecified"));
                let method = escape_json_str(&r.method);
                let path = escape_json_str(&redact_secret_literals(&r.path));
                write!(
                    writer,
                    "{{\"method\":\"{method}\",\"path\":\"{path}\",\"auth\":\"{auth}\"}}"
                )?;
            }
            writeln!(writer, "]")
        }
        OutputFormat::Table => {
            writeln!(writer, "METHOD\tPATH\tAUTH")?;
            for r in routes {
                let auth = r.auth_posture.as_deref().unwrap_or("unspecified");
                writeln!(
                    writer,
                    "{}\t{}\t{auth}",
                    r.method,
                    redact_secret_literals(&r.path)
                )?;
            }
            Ok(())
        }
        OutputFormat::Text => {
            for r in routes {
                let auth = r.auth_posture.as_deref().unwrap_or("unspecified");
                writeln!(
                    writer,
                    "{} {} [{auth}]",
                    r.method,
                    redact_secret_literals(&r.path)
                )?;
            }
            Ok(())
        }
        OutputFormat::Dot => render_routes_dot(routes, writer),
    }
}

/// Renders an `OpenAPI` 3.1 specification in JSON or summary text/table format.
///
/// # Errors
/// Returns an I/O error if writing fails.
pub fn render_openapi<W: Write>(
    routes: &[RouteEntry],
    format: OutputFormat,
    writer: &mut W,
) -> io::Result<()> {
    if matches!(format, OutputFormat::Text | OutputFormat::Table) {
        writeln!(writer, "OpenAPI 3.1.0 ({} routes)", routes.len())?;
        for r in routes {
            writeln!(
                writer,
                "  {} {}",
                r.method.to_ascii_uppercase(),
                redact_secret_literals(&r.path)
            )?;
        }
        return Ok(());
    }
    if matches!(format, OutputFormat::Dot) {
        return render_openapi_dot(routes, writer);
    }
    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for r in routes {
        grouped
            .entry(redact_secret_literals(&r.path))
            .or_default()
            .push(r.method.to_ascii_lowercase());
    }
    let ver = escape_json_str(env!("CARGO_PKG_VERSION"));
    write!(
        writer,
        "{{\"openapi\":\"3.1.0\",\"info\":{{\"title\":\"Orion API\",\"version\":\"{ver}\"}},\"paths\":{{"
    )?;
    for (p_idx, (path, methods)) in grouped.iter().enumerate() {
        if p_idx > 0 {
            write!(writer, ",")?;
        }
        let esc_path = escape_json_str(path);
        write!(writer, "\"{esc_path}\":{{")?;
        for (m_idx, method) in methods.iter().enumerate() {
            if m_idx > 0 {
                write!(writer, ",")?;
            }
            let esc_method = escape_json_str(method);
            write!(
                writer,
                "\"{esc_method}\":{{\"responses\":{{\"200\":{{\"description\":\"OK\"}}}}}}"
            )?;
        }
        write!(writer, "}}")?;
    }
    writeln!(writer, "}}}}")
}

/// Renders a valid `.proto` service descriptor (or JSON wrapper when `--output json`).
///
/// # Errors
/// Returns an I/O error if writing fails.
pub fn render_proto<W: Write>(
    routes: &[RouteEntry],
    format: OutputFormat,
    writer: &mut W,
) -> io::Result<()> {
    let mut proto = String::from(
        "syntax = \"proto3\";\npackage orion.v1;\n\n\
         message OrionRequest {\n  bytes payload = 1;\n}\n\n\
         message OrionResponse {\n  bytes payload = 1;\n}\n\n\
         service OrionService {\n",
    );
    for (idx, r) in routes.iter().enumerate() {
        let method = sanitize_comment(&r.method);
        let path = sanitize_comment(&redact_secret_literals(&r.path));
        let _ = writeln!(
            proto,
            "  rpc Call{idx} (OrionRequest) returns (OrionResponse); // {method} {path}"
        );
    }
    proto.push_str("}\n");

    match format {
        OutputFormat::Json => {
            let esc = escape_json_str(&proto);
            writeln!(writer, "{{\"syntax\":\"proto3\",\"proto\":\"{esc}\"}}")
        }
        OutputFormat::Text | OutputFormat::Table | OutputFormat::Dot => {
            writer.write_all(proto.as_bytes())
        }
    }
}

fn write_modules_json<W: Write>(modules: &[ModuleNode], writer: &mut W) -> io::Result<()> {
    write!(writer, "[")?;
    for (idx, m) in modules.iter().enumerate() {
        if idx > 0 {
            write!(writer, ",")?;
        }
        let name = escape_json_str(&m.name);
        write!(writer, "{{\"name\":\"{name}\",\"deps\":[")?;
        for (d_idx, dep) in m.deps.iter().enumerate() {
            if d_idx > 0 {
                write!(writer, ",")?;
            }
            let esc_dep = escape_json_str(dep);
            write!(writer, "\"{esc_dep}\"")?;
        }
        write!(writer, "]}}")?;
    }
    write!(writer, "]")
}

/// Renders the module graph in the requested output format.
///
/// # Errors
/// Returns an I/O error if writing fails.
pub fn render_graph<W: Write>(
    modules: &[ModuleNode],
    format: OutputFormat,
    writer: &mut W,
) -> io::Result<()> {
    match format {
        OutputFormat::Dot => {
            writeln!(writer, "digraph orion {{")?;
            for m in modules {
                let src = escape_dot_str(&m.name);
                if m.deps.is_empty() {
                    writeln!(writer, "  \"{src}\";")?;
                } else {
                    for dep in &m.deps {
                        let dst = escape_dot_str(dep);
                        writeln!(writer, "  \"{src}\" -> \"{dst}\";")?;
                    }
                }
            }
            writeln!(writer, "}}")
        }
        OutputFormat::Json => {
            write_modules_json(modules, writer)?;
            writeln!(writer)
        }
        OutputFormat::Table | OutputFormat::Text => {
            for m in modules {
                writeln!(writer, "{} -> [{}]", m.name, m.deps.join(", "))?;
            }
            Ok(())
        }
    }
}

/// Renders the dependency graph together with operational counters.
///
/// # Errors
///
/// Returns an I/O error when writing to `writer` fails.
pub fn render_graph_with_metrics<W: Write>(
    modules: &[ModuleNode],
    http_errors: u64,
    format: OutputFormat,
    writer: &mut W,
) -> io::Result<()> {
    if format != OutputFormat::Json {
        return render_graph(modules, format, writer);
    }
    write!(writer, "{{\"modules\":")?;
    write_modules_json(modules, writer)?;
    writeln!(writer, ",\"orion_http_errors_total\":{http_errors}}}")
}

/// Renders `doctor` security posture findings.
///
/// # Errors
/// Returns an I/O error if writing fails.
pub fn render_doctor<W: Write>(
    findings: &[DoctorFinding],
    format: OutputFormat,
    writer: &mut W,
) -> io::Result<()> {
    match format {
        OutputFormat::Json => {
            write!(writer, "[")?;
            for (idx, f) in findings.iter().enumerate() {
                if idx > 0 {
                    write!(writer, ",")?;
                }
                let route = escape_json_str(&redact_secret_literals(&f.route));
                let msg = escape_json_str(&redact_secret_literals(&f.message));
                write!(writer, "{{\"route\":\"{route}\",\"message\":\"{msg}\"}}")?;
            }
            writeln!(writer, "]")
        }
        OutputFormat::Table => {
            writeln!(writer, "ROUTE\tISSUE")?;
            for f in findings {
                writeln!(
                    writer,
                    "{}\t{}",
                    redact_secret_literals(&f.route),
                    redact_secret_literals(&f.message)
                )?;
            }
            Ok(())
        }
        OutputFormat::Text | OutputFormat::Dot => {
            if findings.is_empty() {
                writeln!(writer, "OK: all routes declare explicit auth posture")
            } else {
                for f in findings {
                    writeln!(
                        writer,
                        "WARN {}: {}",
                        redact_secret_literals(&f.route),
                        redact_secret_literals(&f.message)
                    )?;
                }
                Ok(())
            }
        }
    }
}

/// Renders operational counters.
///
/// # Errors
///
/// Returns an I/O error when writing to `writer` fails.
pub fn render_metrics<W: Write>(
    http_errors: u64,
    format: OutputFormat,
    writer: &mut W,
) -> io::Result<()> {
    match format {
        OutputFormat::Json => writeln!(
            writer,
            "{{\"orion_http_errors_total\":{http_errors}}}"
        ),
        OutputFormat::Text | OutputFormat::Table | OutputFormat::Dot => {
            writeln!(writer, "orion_http_errors_total {http_errors}")
        }
    }
}
