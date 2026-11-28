//! Output formatters for CLI inspection commands.

use std::io::{self, Write};

use crate::OutputFormat;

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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorFinding {
    /// Affected route label.
    pub route: String,
    /// Diagnostic explanation.
    pub message: String,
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
                let auth = r.auth_posture.as_deref().unwrap_or("unspecified");
                write!(
                    writer,
                    "{{\"method\":\"{}\",\"path\":\"{}\",\"auth\":\"{auth}\"}}",
                    r.method, r.path
                )?;
            }
            writeln!(writer, "]")
        }
        OutputFormat::Table => {
            writeln!(writer, "METHOD\tPATH\tAUTH")?;
            for r in routes {
                let auth = r.auth_posture.as_deref().unwrap_or("unspecified");
                writeln!(writer, "{}\t{}\t{auth}", r.method, r.path)?;
            }
            Ok(())
        }
        OutputFormat::Text | OutputFormat::Dot => {
            for r in routes {
                let auth = r.auth_posture.as_deref().unwrap_or("unspecified");
                writeln!(writer, "{} {} [{auth}]", r.method, r.path)?;
            }
            Ok(())
        }
    }
}

/// Renders an `OpenAPI` 3.1 JSON skeleton for the inspected routes.
///
/// # Errors
/// Returns an I/O error if writing fails.
pub fn render_openapi<W: Write>(routes: &[RouteEntry], writer: &mut W) -> io::Result<()> {
    write!(
        writer,
        "{{\"openapi\":\"3.1.0\",\"info\":{{\"title\":\"Orion API\",\"version\":\"0.2.0\"}},\"paths\":{{"
    )?;
    for (idx, r) in routes.iter().enumerate() {
        if idx > 0 {
            write!(writer, ",")?;
        }
        let method = r.method.to_ascii_lowercase();
        write!(
            writer,
            "\"{}\":{{\"{method}\":{{\"responses\":{{\"200\":{{\"description\":\"OK\"}}}}}}}}",
            r.path
        )?;
    }
    writeln!(writer, "}}}}")
}

/// Renders a `.proto` service descriptor for the inspected routes.
///
/// # Errors
/// Returns an I/O error if writing fails.
pub fn render_proto<W: Write>(routes: &[RouteEntry], writer: &mut W) -> io::Result<()> {
    writeln!(writer, "syntax = \"proto3\";")?;
    writeln!(writer, "package orion.v1;")?;
    writeln!(writer, "service OrionService {{")?;
    for (idx, r) in routes.iter().enumerate() {
        writeln!(
            writer,
            "  rpc Call{idx} (OrionRequest) returns (OrionResponse); // {} {}",
            r.method, r.path
        )?;
    }
    writeln!(writer, "}}")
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
                for dep in &m.deps {
                    writeln!(writer, "  \"{}\" -> \"{dep}\";", m.name)?;
                }
            }
            writeln!(writer, "}}")
        }
        OutputFormat::Json => {
            write!(writer, "[")?;
            for (idx, m) in modules.iter().enumerate() {
                if idx > 0 {
                    write!(writer, ",")?;
                }
                write!(writer, "{{\"name\":\"{}\",\"deps\":{}}}", m.name, m.deps.len())?;
            }
            writeln!(writer, "]")
        }
        OutputFormat::Table | OutputFormat::Text => {
            for m in modules {
                writeln!(writer, "{} -> [{}]", m.name, m.deps.join(", "))?;
            }
            Ok(())
        }
    }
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
                write!(
                    writer,
                    "{{\"route\":\"{}\",\"message\":\"{}\"}}",
                    f.route, f.message
                )?;
            }
            writeln!(writer, "]")
        }
        OutputFormat::Table => {
            writeln!(writer, "ROUTE\tISSUE")?;
            for f in findings {
                writeln!(writer, "{}\t{}", f.route, f.message)?;
            }
            Ok(())
        }
        OutputFormat::Text | OutputFormat::Dot => {
            if findings.is_empty() {
                writeln!(writer, "OK: all routes declare explicit auth posture")
            } else {
                for f in findings {
                    writeln!(writer, "WARN {}: {}", f.route, f.message)?;
                }
                Ok(())
            }
        }
    }
}
