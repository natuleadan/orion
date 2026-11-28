//! Operational inspection, code generation, and diagnostics CLI for Orion.

mod render;

use std::fmt;
use std::io::Write;
use std::path::PathBuf;

use orion_gen::{DomainSpec, GenError, generate_to_dir};

pub use render::{
    DoctorFinding, ModuleNode, RouteEntry, render_doctor, render_graph, render_openapi,
    render_proto, render_routes,
};

/// Supported CLI output formats.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutputFormat {
    /// Human-readable plain text.
    #[default]
    Text,
    /// Structured JSON output.
    Json,
    /// Aligned tabular output.
    Table,
    /// Graphviz DOT output.
    Dot,
}

impl OutputFormat {
    /// Parses a format flag value (`json`, `table`, `text`, `dot`).
    ///
    /// # Errors
    /// Returns [`CommandFailure::InvalidFlag`] if `raw` is not a recognized format.
    pub fn parse(raw: &str) -> Result<Self, CommandFailure> {
        match raw {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "table" => Ok(Self::Table),
            "dot" => Ok(Self::Dot),
            _ => Err(CommandFailure::InvalidFlag(format!("unsupported --output '{raw}'"))),
        }
    }
}

/// Parsed CLI command.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    /// Prints runtime startup plan (dry-run inspection).
    Start {
        /// Bind address string.
        bind: String,
    },
    /// Lists registered routes.
    Routes,
    /// Emits `OpenAPI` 3.1 document.
    OpenApi,
    /// Emits `.proto` service descriptor.
    Proto,
    /// Emits module and route dependency graph.
    Graph,
    /// Runs security posture diagnostics (auth vs anonymous).
    Doctor,
    /// Generates a 6-file hexagonal domain module.
    Gen {
        /// Domain `snake_case` name.
        domain: String,
        /// Target parent directory.
        out_dir: PathBuf,
    },
    /// Prints CLI and workspace version.
    Version,
}

/// Inspection metadata supplied to the CLI runner.
#[derive(Debug, Clone, Default)]
pub struct InspectionSnapshot {
    /// Registered routes.
    pub routes: Vec<RouteEntry>,
    /// Module graph nodes.
    pub modules: Vec<ModuleNode>,
}

/// Errors produced by CLI parsing or execution.
#[non_exhaustive]
#[derive(Debug)]
pub enum CommandFailure {
    /// Missing or unknown command.
    UnknownCommand(String),
    /// Invalid CLI flag or argument.
    InvalidFlag(String),
    /// Domain generator failure.
    Gen(GenError),
    /// Writer I/O failure.
    Io(std::io::Error),
}

impl fmt::Display for CommandFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownCommand(cmd) => write!(f, "unknown command: {cmd}"),
            Self::InvalidFlag(msg) => write!(f, "invalid argument: {msg}"),
            Self::Gen(err) => write!(f, "{err}"),
            Self::Io(err) => write!(f, "output error: {err}"),
        }
    }
}

impl std::error::Error for CommandFailure {}

impl From<GenError> for CommandFailure {
    fn from(err: GenError) -> Self {
        Self::Gen(err)
    }
}

impl From<std::io::Error> for CommandFailure {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Parses CLI arguments (excluding `argv[0]`) into a command and output format.
///
/// # Errors
/// Returns [`CommandFailure`] if the command is missing/unknown or `--output` is invalid.
pub fn parse_args(args: &[&str]) -> Result<(CliCommand, OutputFormat), CommandFailure> {
    let mut format = OutputFormat::Text;
    let mut positional = Vec::new();
    let mut i = 0;

    while i < args.len() {
        let arg = args[i];
        if arg == "--output" {
            let Some(val) = args.get(i + 1) else {
                return Err(CommandFailure::InvalidFlag("--output requires a value".to_owned()));
            };
            format = OutputFormat::parse(val)?;
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--output=") {
            format = OutputFormat::parse(val)?;
            i += 1;
        } else {
            positional.push(arg);
            i += 1;
        }
    }

    let Some(&cmd) = positional.first() else {
        return Err(CommandFailure::UnknownCommand("<empty>".to_owned()));
    };

    let parsed = match cmd {
        "start" => CliCommand::Start {
            bind: positional.get(1).copied().unwrap_or("127.0.0.1:8080").to_owned(),
        },
        "routes" => CliCommand::Routes,
        "openapi" => CliCommand::OpenApi,
        "proto" => CliCommand::Proto,
        "graph" => CliCommand::Graph,
        "doctor" => CliCommand::Doctor,
        "version" => CliCommand::Version,
        "gen" => {
            let Some(&domain) = positional.get(1) else {
                return Err(CommandFailure::InvalidFlag("gen requires <domain>".to_owned()));
            };
            let out_dir = PathBuf::from(positional.get(2).copied().unwrap_or("src/modules"));
            CliCommand::Gen {
                domain: domain.to_owned(),
                out_dir,
            }
        }
        other => return Err(CommandFailure::UnknownCommand(other.to_owned())),
    };

    Ok((parsed, format))
}

/// Executes a parsed CLI command, writing formatted output to `writer`.
///
/// # Errors
/// Returns [`CommandFailure`] if generation or writing fails.
pub fn execute<W: Write>(
    cmd: &CliCommand,
    format: OutputFormat,
    snapshot: &InspectionSnapshot,
    writer: &mut W,
) -> Result<(), CommandFailure> {
    match cmd {
        CliCommand::Version => {
            let ver = env!("CARGO_PKG_VERSION");
            match format {
                OutputFormat::Json => writeln!(writer, "{{\"version\":\"{ver}\"}}")?,
                OutputFormat::Text | OutputFormat::Table | OutputFormat::Dot => {
                    writeln!(writer, "orion {ver}")?;
                }
            }
        }
        CliCommand::Start { bind } => match format {
            OutputFormat::Json => {
                writeln!(writer, "{{\"status\":\"ready\",\"bind\":\"{bind}\"}}")?;
            }
            OutputFormat::Text | OutputFormat::Table | OutputFormat::Dot => {
                writeln!(writer, "orion server ready on {bind}")?;
            }
        },
        CliCommand::Routes => render_routes(&snapshot.routes, format, writer)?,
        CliCommand::OpenApi => render_openapi(&snapshot.routes, writer)?,
        CliCommand::Proto => render_proto(&snapshot.routes, writer)?,
        CliCommand::Graph => render_graph(&snapshot.modules, format, writer)?,
        CliCommand::Doctor => {
            let findings = audit_routes(&snapshot.routes);
            render_doctor(&findings, format, writer)?;
        }
        CliCommand::Gen { domain, out_dir } => {
            let written = generate_to_dir(&DomainSpec::new(domain), out_dir)?;
            match format {
                OutputFormat::Json => {
                    writeln!(
                        writer,
                        "{{\"domain\":\"{domain}\",\"files\":{}}}",
                        written.len()
                    )?;
                }
                OutputFormat::Text | OutputFormat::Table | OutputFormat::Dot => {
                    writeln!(writer, "generated {} files for '{domain}'", written.len())?;
                }
            }
        }
    }
    Ok(())
}

/// Audits routes for missing explicit `Auth` or `AllowAnonymous` posture.
#[must_use]
pub fn audit_routes(routes: &[RouteEntry]) -> Vec<DoctorFinding> {
    routes
        .iter()
        .filter(|r| r.auth_posture.is_none())
        .map(|r| DoctorFinding {
            route: format!("{} {}", r.method, r.path),
            message: "missing explicit Auth or AllowAnonymous posture".to_owned(),
        })
        .collect()
}
