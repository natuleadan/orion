#![doc = include_str!("../README.md")]

mod deploy;
mod kube_flags;
mod error;
mod snapshot;
mod workspace_snapshot;
mod redact;
mod render;
mod render_dot;
mod schema_ops;

use std::io::Write;
use std::path::PathBuf;

use orion_gen::{ScaffoldBundleKind, ScaffoldKind};

pub use deploy::{DeployTarget, execute_deploy, parse_deploy};
use deploy::{ExtractedFlags, extract_flags};
pub use error::CommandFailure;
pub use snapshot::{InspectionSnapshot, default_workspace_snapshot};
pub use workspace_snapshot::workspace_snapshot;
pub use redact::redact_secret_literals;
pub use render::{
    DoctorFinding, ModuleNode, RouteEntry, escape_json_str, render_doctor, render_graph,
    render_graph_with_metrics, render_metrics, render_openapi, render_proto, render_routes,
};

const SECRET_PATTERNS: &[&str] = &[
    "password=",
    "secret=",
    "token=",
    "api_key=",
    "AKIA",
    "-----BEGIN",
];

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
    /// Runs security posture diagnostics (auth vs anonymous and secret scan).
    Doctor,
    /// Generates a compilable hexagonal domain module.
    Gen {
        /// Domain `snake_case` name.
        domain: String,
        /// Target parent directory.
        out_dir: PathBuf,
        /// Optional local template-override directory (`--templates`).
        templates: Option<PathBuf>,
    },
    /// Regenerates generated files, preserving the `custom.rs` extension point.
    Regen {
        /// Domain `snake_case` name.
        domain: String,
        /// Target parent directory.
        out_dir: PathBuf,
        /// Optional local template-override directory (`--templates`).
        templates: Option<PathBuf>,
    },
    /// Verifies generated files match a fresh deterministic render without modifying disk.
    RegenCheck {
        /// Domain `snake_case` name.
        domain: String,
        /// Target parent directory.
        out_dir: PathBuf,
        /// Optional local template-override directory (`--templates`).
        templates: Option<PathBuf>,
    },
    /// Compares two `OpenAPI` JSON documents for breaking removals vs additive changes.
    SchemaDiff {
        /// Path to the current `OpenAPI` JSON document.
        current: PathBuf,
        /// Path to the baseline `OpenAPI` JSON document (`--against`).
        against: PathBuf,
    },
    /// Generates a complete single-service application scaffold.
    GenApp {
        /// Application `snake_case` name.
        name: String,
        /// Target parent directory.
        out_dir: PathBuf,
    },
    /// Generates one standalone artifact file.
    GenArtifact {
        /// Artifact kind.
        kind: ScaffoldKind,
        /// Artifact `snake_case` name.
        name: String,
        /// Target directory.
        out_dir: PathBuf,
    },
    /// Generates a ready-made resource module tree.
    GenReady {
        /// Ready-resource kind.
        kind: ScaffoldBundleKind,
        /// Target parent directory.
        out_dir: PathBuf,
    },
    /// Prints operational counters such as `orion_http_errors_total`.
    Metrics,
    /// Opt-in container or Kubernetes manifest generation.
    Deploy(DeployTarget),
    /// Renders entity structs from a bounded DDL schema file.
    Model {
        /// Path to the `.sql` schema file.
        ddl_path: PathBuf,
    },
    /// Prints CLI and workspace version.
    Version,
}

/// Parses CLI arguments (excluding `argv[0]`) into a command and output format.
///
/// # Errors
/// Returns [`CommandFailure`] if the command is missing/unknown or `--output` is invalid.
pub fn parse_args(args: &[&str]) -> Result<(CliCommand, OutputFormat), CommandFailure> {
    let ExtractedFlags { positional, format, output_file, manifest_path, templates, check, against, kube } = extract_flags(args)?;
    let kube_flags_present = kube.present();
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
        "metrics" => CliCommand::Metrics,
        "version" => CliCommand::Version,
        "gen" | "regen" => parse_gen_command(
            cmd,
            &positional,
            templates.as_deref(),
            if check { RegenMode::Check } else { RegenMode::Write },
        )?,
        "schema-diff" => {
            let Some(&current) = positional.get(1) else {
                return Err(CommandFailure::InvalidFlag("schema-diff requires <current.json>".to_owned()));
            };
            let Some(ref baseline) = against else {
                return Err(CommandFailure::InvalidFlag("schema-diff requires --against <baseline.json>".to_owned()));
            };
            CliCommand::SchemaDiff {
                current: PathBuf::from(current),
                against: PathBuf::from(baseline),
            }
        }
        "model" => {
            let Some(&ddl) = positional.get(1) else {
                return Err(CommandFailure::InvalidFlag("model requires <schema.sql>".to_owned()));
            };
            CliCommand::Model { ddl_path: PathBuf::from(ddl) }
        }
        "docker" | "kube" | "cronjob" => {
            let target = parse_deploy(cmd, &positional)?;
            let target = match &manifest_path {
                Some(path) if cmd == "docker" => target.with_manifest_path(path.clone()),
                Some(_) => {
                    return Err(CommandFailure::InvalidFlag(
                        "--manifest-path is only supported for docker".to_owned(),
                    ));
                }
                None => target,
            };
            let target = match &output_file {
                Some(path) => target.with_output_file(path.clone()),
                None => target,
            };
            let target = if cmd == "kube" {
                target.with_kube_options(kube.options()?)
            } else {
                target
            };
            CliCommand::Deploy(target)
        }
        other => return Err(CommandFailure::UnknownCommand(other.to_owned())),
    };

    if manifest_path.is_some() && !matches!(parsed, CliCommand::Deploy(DeployTarget::Docker { .. })) {
        return Err(CommandFailure::InvalidFlag("--manifest-path is only supported for docker".to_owned()));
    }
    if output_file.is_some() && !matches!(parsed, CliCommand::Deploy(_)) {
        return Err(CommandFailure::InvalidFlag("--file is only supported for docker/kube/cronjob".to_owned()));
    }
    if templates.is_some() && !matches!(parsed, CliCommand::Gen { .. } | CliCommand::Regen { .. } | CliCommand::RegenCheck { .. }) {
        return Err(CommandFailure::InvalidFlag("--templates is only supported for gen/regen".to_owned()));
    }
    if check && !matches!(parsed, CliCommand::RegenCheck { .. }) {
        return Err(CommandFailure::InvalidFlag("--check is only supported for regen".to_owned()));
    }
    if against.is_some() && !matches!(parsed, CliCommand::SchemaDiff { .. }) {
        return Err(CommandFailure::InvalidFlag("--against is only supported for schema-diff".to_owned()));
    }
    if kube_flags_present && !matches!(parsed, CliCommand::Deploy(DeployTarget::Kube { .. })) {
        return Err(CommandFailure::InvalidFlag("--namespace/--cpu-*/--memory-*/--hpa-* flags are only supported for kube".to_owned()));
    }
    Ok((parsed, format))
}

#[derive(Clone, Copy)]
enum RegenMode {
    Write,
    Check,
}

fn parse_gen_command(
    cmd: &str,
    positional: &[&str],
    templates: Option<&str>,
    mode: RegenMode,
) -> Result<CliCommand, CommandFailure> {
    let Some(&head) = positional.get(1) else {
        return Err(CommandFailure::InvalidFlag("gen requires <domain>".to_owned()));
    };
    Ok(if cmd == "gen" && head == "app" {
        let Some(&name) = positional.get(2) else {
            return Err(CommandFailure::InvalidFlag("gen app requires <name>".to_owned()));
        };
        CliCommand::GenApp {
            name: name.to_owned(),
            out_dir: PathBuf::from(positional.get(3).copied().unwrap_or(".")),
        }
    } else if cmd == "gen" && head == "ready-resource" {
        let kind = positional
            .get(2)
            .and_then(|value| ScaffoldBundleKind::parse(value))
            .ok_or_else(|| CommandFailure::InvalidFlag("gen ready-resource requires <auth|file-upload|email>".to_owned()))?;
        CliCommand::GenReady {
            kind,
            out_dir: PathBuf::from(positional.get(3).copied().unwrap_or("src/modules")),
        }
    } else if cmd == "gen" && head != "resource" {
        if let Some(kind) = ScaffoldKind::parse(head) {
            let Some(&name) = positional.get(2) else {
                return Err(CommandFailure::InvalidFlag("gen artifact requires <name>".to_owned()));
            };
            CliCommand::GenArtifact {
                kind,
                name: name.to_owned(),
                out_dir: PathBuf::from(positional.get(3).copied().unwrap_or("src/modules")),
            }
        } else {
            CliCommand::Gen { domain: head.to_owned(), out_dir: PathBuf::from(positional.get(2).copied().unwrap_or("src/modules")), templates: templates.map(PathBuf::from) }
        }
    } else if cmd == "regen" {
        let out_dir = PathBuf::from(positional.get(2).copied().unwrap_or("src/modules"));
        let templates = templates.map(PathBuf::from);
        match mode {
            RegenMode::Check => CliCommand::RegenCheck { domain: head.to_owned(), out_dir, templates },
            RegenMode::Write => CliCommand::Regen { domain: head.to_owned(), out_dir, templates },
        }
    } else {
        let domain = if head == "resource" {
            positional.get(2).copied().ok_or_else(|| CommandFailure::InvalidFlag("gen resource requires <domain>".to_owned()))?
        } else {
            head
        };
        let out_dir = PathBuf::from(positional.get(3).copied().unwrap_or(positional.get(2).copied().unwrap_or("src/modules")));
        CliCommand::Gen { domain: domain.to_owned(), out_dir, templates: templates.map(PathBuf::from) }
    }
    )
}

/// Executes a parsed CLI command, writing formatted output to `writer`.
///
/// # Errors
///
/// Returns [`CommandFailure`] if generation, writing, or `doctor` posture checks fail.
pub fn execute<W: Write>(
    cmd: &CliCommand,
    format: OutputFormat,
    snapshot: &InspectionSnapshot,
    writer: &mut W,
) -> Result<(), CommandFailure> {
    if schema_ops::execute_gen(cmd, format, writer)? {
        return Ok(());
    }
    match cmd {
        CliCommand::SchemaDiff { current, against } => {
            schema_ops::execute_schema_diff(current, against, format, writer)?;
        }
        CliCommand::Model { ddl_path } => {
            let sql = std::fs::read_to_string(ddl_path).map_err(CommandFailure::Io)?;
            let tables = orion_gen::parse_ddl(&sql).map_err(CommandFailure::Gen)?;
            for table in &tables {
                let entity = orion_gen::render_ddl_entity(table).map_err(CommandFailure::Gen)?;
                write!(writer, "{entity}")?;
            }
        }
        CliCommand::Deploy(target) => execute_deploy(target, format, writer)?,
        CliCommand::Metrics => {
            render_metrics(orion_contracts::http_errors_total(), format, writer)?;
        }
        CliCommand::Version => {
            let ver = escape_json_str(env!("CARGO_PKG_VERSION"));
            let pkg = escape_json_str(env!("CARGO_PKG_NAME"));
            let sha = escape_json_str(option_env!("ORION_GIT_SHA").unwrap_or("unknown"));
            let rustc = escape_json_str(option_env!("ORION_RUSTC_VERSION").unwrap_or("unknown"));
            let features = escape_json_str(option_env!("ORION_FEATURES").unwrap_or(""));
            match format {
                OutputFormat::Json => writeln!(
                    writer,
                    "{{\"package\":\"{pkg}\",\"version\":\"{ver}\",\"rustc\":\"{rustc}\",\"features\":\"{features}\",\"git_sha\":\"{sha}\"}}"
                )?,
                OutputFormat::Text | OutputFormat::Table | OutputFormat::Dot => {
                    writeln!(writer, "orion {ver} ({pkg}, rustc {rustc}, features {features}, sha {sha})")?;
                }
            }
        }
        CliCommand::Start { bind } => match format {
            OutputFormat::Json => {
                let esc_bind = escape_json_str(bind);
                writeln!(writer, "{{\"status\":\"dry-run\",\"bind\":\"{esc_bind}\"}}")?;
            }
            OutputFormat::Text | OutputFormat::Table | OutputFormat::Dot => {
                writeln!(writer, "orion dry-run plan for {bind}")?;
            }
        },
        CliCommand::Routes => render_routes(&snapshot.routes, format, writer)?,
        CliCommand::OpenApi => render_openapi(&snapshot.routes, format, writer)?,
        CliCommand::Proto => render_proto(&snapshot.routes, format, writer)?,
        CliCommand::Graph => render_graph_with_metrics(
            &snapshot.modules,
            orion_contracts::http_errors_total(),
            format,
            writer,
        )?,
        CliCommand::Doctor => {
            let findings = audit_routes(&snapshot.routes);
            render_doctor(&findings, format, writer)?;
            if !findings.is_empty() {
                return Err(CommandFailure::DoctorFindings(findings.len()));
            }
        }
        _ => {}
    }
    Ok(())
}

/// Audits routes for missing explicit `Auth` or `AllowAnonymous` posture and secret leaks.
#[must_use]
pub fn audit_routes(routes: &[RouteEntry]) -> Vec<DoctorFinding> {
    let mut findings = Vec::new();
    for r in routes {
        let label = format!("{} {}", r.method, r.path);
        if r.auth_posture.is_none() {
            findings.push(DoctorFinding {
                route: label.clone(),
                message: "missing explicit Auth or AllowAnonymous posture".to_owned(),
            });
        }
        let has_secret = SECRET_PATTERNS.iter().any(|p| {
            r.path.contains(p)
                || r.auth_posture
                    .as_deref()
                    .is_some_and(|a| a.contains(p))
        });
        if has_secret {
            findings.push(DoctorFinding {
                route: label,
                message: "potential secret literal detected in route metadata".to_owned(),
            });
        }
    }
    findings
}
