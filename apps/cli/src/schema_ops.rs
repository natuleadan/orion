//! Dry-run regeneration drift checks (`regen --check`) and schema compatibility diffs (`schema-diff --against`).

use std::io::Write;
use std::path::Path;

use orion_gen::{
    AppSpec, CUSTOM_FILE_NAME, DomainSpec, RegenDriftKind, SchemaChangeKind, TemplateSet,
    check_regenerated_dir, diff_openapi_paths, generate_app_to_dir, generate_artifact_to_dir,
    generate_ready_to_dir, generate_to_dir, generate_to_dir_with_templates, regenerate_to_dir,
    regenerate_to_dir_with_templates,
};

use crate::{CliCommand, CommandFailure, OutputFormat, escape_json_str};

/// Executes code-generation and regeneration commands, returning `Ok(false)` for other commands.
///
/// # Errors
///
/// Returns [`CommandFailure`] if generation, drift checking, or output writing fails.
pub(crate) fn execute_gen<W: Write>(
    cmd: &CliCommand,
    format: OutputFormat,
    writer: &mut W,
) -> Result<bool, CommandFailure> {
    let handled = matches!(
        cmd,
        CliCommand::Gen { .. }
            | CliCommand::Regen { .. }
            | CliCommand::RegenCheck { .. }
            | CliCommand::GenApp { .. }
            | CliCommand::GenArtifact { .. }
            | CliCommand::GenReady { .. }
    );
    if !handled {
        return Ok(false);
    }
    match cmd {
        CliCommand::RegenCheck { domain, out_dir, templates } => {
            execute_regen_check(domain, out_dir, templates.as_deref(), format, writer)?;
        }
        CliCommand::Regen { domain, out_dir, templates } => {
            execute_regen_write(domain, out_dir, templates.as_deref(), format, writer)?;
        }
        CliCommand::Gen { domain, out_dir, templates } => {
            execute_domain_gen(domain, out_dir, templates.as_deref(), format, writer)?;
        }
        CliCommand::GenApp { name, out_dir } => {
            let written = generate_app_to_dir(&AppSpec::new(name), out_dir)?;
            match format {
                OutputFormat::Json => {
                    let esc_name = escape_json_str(name);
                    writeln!(writer, "{{\"app\":\"{esc_name}\",\"files\":{}}}", written.len())?;
                }
                OutputFormat::Text | OutputFormat::Table | OutputFormat::Dot => {
                    writeln!(writer, "generated app '{name}' with {} files", written.len())?;
                }
            }
        }
        CliCommand::GenArtifact { kind, name, out_dir } => {
            let written = generate_artifact_to_dir(*kind, name, out_dir)?;
            match format {
                OutputFormat::Json => {
                    let esc_name = escape_json_str(name);
                    writeln!(
                        writer,
                        "{{\"artifact\":\"{}\",\"name\":\"{esc_name}\",\"files\":{}}}",
                        kind.file_name(),
                        written.len()
                    )?;
                }
                OutputFormat::Text | OutputFormat::Table | OutputFormat::Dot => {
                    writeln!(writer, "generated artifact '{}' for '{name}'", kind.file_name())?;
                }
            }
        }
        CliCommand::GenReady { kind, out_dir } => {
            let written = generate_ready_to_dir(*kind, out_dir)?;
            match format {
                OutputFormat::Json => {
                    writeln!(
                        writer,
                        "{{\"scaffold_bundle\":\"{}\",\"files\":{}}}",
                        kind.dir_name(),
                        written.len()
                    )?;
                }
                OutputFormat::Text | OutputFormat::Table | OutputFormat::Dot => {
                    writeln!(
                        writer,
                        "generated ready-resource '{}' with {} files",
                        kind.dir_name(),
                        written.len()
                    )?;
                }
            }
        }
        _ => {}
    }
    Ok(true)
}

fn execute_regen_write<W: Write>(
    domain: &str,
    out_dir: &Path,
    templates: Option<&Path>,
    format: OutputFormat,
    writer: &mut W,
) -> Result<(), CommandFailure> {
    let written = match templates {
        Some(dir) => {
            let set = TemplateSet::load_from_dir(dir)?;
            regenerate_to_dir_with_templates(&DomainSpec::new(domain), out_dir, &set)?
        }
        None => regenerate_to_dir(&DomainSpec::new(domain), out_dir)?,
    };
    let custom_preserved = !written.iter().any(|path| path.ends_with(CUSTOM_FILE_NAME));
    let custom_note = if custom_preserved { "preserved" } else { "created" };
    match format {
        OutputFormat::Json => {
            let esc_domain = escape_json_str(domain);
            writeln!(
                writer,
                "{{\"domain\":\"{esc_domain}\",\"files\":{},\"custom_preserved\":{custom_preserved}}}",
                written.len()
            )?;
        }
        OutputFormat::Text | OutputFormat::Table | OutputFormat::Dot => {
            writeln!(
                writer,
                "regenerated {} files for '{domain}' (custom.rs {custom_note})",
                written.len()
            )?;
        }
    }
    Ok(())
}

fn execute_domain_gen<W: Write>(
    domain: &str,
    out_dir: &Path,
    templates: Option<&Path>,
    format: OutputFormat,
    writer: &mut W,
) -> Result<(), CommandFailure> {
    let written = match templates {
        Some(dir) => {
            let set = TemplateSet::load_from_dir(dir)?;
            generate_to_dir_with_templates(&DomainSpec::new(domain), out_dir, &set)?
        }
        None => generate_to_dir(&DomainSpec::new(domain), out_dir)?,
    };
    match format {
        OutputFormat::Json => {
            let esc_domain = escape_json_str(domain);
            writeln!(
                writer,
                "{{\"domain\":\"{esc_domain}\",\"files\":{}}}",
                written.len()
            )?;
        }
        OutputFormat::Text | OutputFormat::Table | OutputFormat::Dot => {
            writeln!(writer, "generated {} files for '{domain}'", written.len())?;
        }
    }
    Ok(())
}

/// Runs `orion regen --check` without modifying disk and writes the report to `writer`.
///
/// # Errors
///
/// Returns [`CommandFailure::RegenDrift`] when drift is found, or [`CommandFailure::Gen`]/`Io`
/// when template loading, reading, or output writing fails.
pub(crate) fn execute_regen_check<W: Write>(
    domain: &str,
    out_dir: &Path,
    templates: Option<&Path>,
    format: OutputFormat,
    writer: &mut W,
) -> Result<(), CommandFailure> {
    let loaded = match templates {
        Some(dir) => Some(TemplateSet::load_from_dir(dir)?),
        None => None,
    };
    let report = check_regenerated_dir(&DomainSpec::new(domain), out_dir, loaded.as_ref())?;
    match format {
        OutputFormat::Json => {
            let esc_domain = escape_json_str(domain);
            let drifts_json: Vec<String> = report
                .drifts
                .iter()
                .map(|d| {
                    let kind = drift_kind_label(d.kind);
                    let file = escape_json_str(&d.file_name);
                    format!("{{\"file\":\"{file}\",\"kind\":\"{kind}\"}}")
                })
                .collect();
            writeln!(
                writer,
                "{{\"domain\":\"{esc_domain}\",\"clean\":{},\"checked\":{},\"drifts\":[{}]}}",
                report.is_clean(),
                report.manifest.len(),
                drifts_json.join(",")
            )?;
        }
        OutputFormat::Text | OutputFormat::Table | OutputFormat::Dot => {
            if report.is_clean() {
                writeln!(
                    writer,
                    "regen check clean for '{domain}' ({} files verified)",
                    report.manifest.len()
                )?;
            } else {
                for drift in &report.drifts {
                    writeln!(
                        writer,
                        "drift [{}]: {}",
                        drift_kind_label(drift.kind),
                        drift.file_name
                    )?;
                }
            }
        }
    }
    if report.is_clean() {
        Ok(())
    } else {
        Err(CommandFailure::RegenDrift(report.drifts.len()))
    }
}

/// Runs `orion schema-diff <current.json> --against <baseline.json>` and writes the report.
///
/// # Errors
///
/// Returns [`CommandFailure::BreakingSchemaChanges`] when breaking removals are detected,
/// or [`CommandFailure::Io`] if reading either file or writing output fails.
pub(crate) fn execute_schema_diff<W: Write>(
    current_path: &Path,
    against_path: &Path,
    format: OutputFormat,
    writer: &mut W,
) -> Result<(), CommandFailure> {
    let current = std::fs::read_to_string(current_path).map_err(CommandFailure::Io)?;
    let baseline = std::fs::read_to_string(against_path).map_err(CommandFailure::Io)?;
    let report = diff_openapi_paths(&current, &baseline);
    let breaking_count = report
        .changes
        .iter()
        .filter(|c| c.kind == SchemaChangeKind::Breaking)
        .count();

    match format {
        OutputFormat::Json => {
            let items: Vec<String> = report
                .changes
                .iter()
                .map(|c| {
                    let kind = change_kind_label(c.kind);
                    let subject = escape_json_str(&c.subject);
                    let detail = escape_json_str(&c.detail);
                    format!("{{\"kind\":\"{kind}\",\"subject\":\"{subject}\",\"detail\":\"{detail}\"}}")
                })
                .collect();
            writeln!(
                writer,
                "{{\"breaking\":{},\"changes\":[{}]}}",
                report.has_breaking(),
                items.join(",")
            )?;
        }
        OutputFormat::Text | OutputFormat::Table | OutputFormat::Dot => {
            if report.is_empty() {
                writeln!(writer, "schema diff: no changes")?;
            } else {
                for change in &report.changes {
                    writeln!(
                        writer,
                        "[{}] {}: {}",
                        change_kind_label(change.kind),
                        change.subject,
                        change.detail
                    )?;
                }
            }
        }
    }
    if breaking_count > 0 {
        Err(CommandFailure::BreakingSchemaChanges(breaking_count))
    } else {
        Ok(())
    }
}

const fn drift_kind_label(kind: RegenDriftKind) -> &'static str {
    match kind {
        RegenDriftKind::Missing => "missing",
        RegenDriftKind::Modified => "modified",
        RegenDriftKind::SymlinkRejected => "symlink_rejected",
        _ => "unknown",
    }
}

const fn change_kind_label(kind: SchemaChangeKind) -> &'static str {
    match kind {
        SchemaChangeKind::Breaking => "breaking",
        SchemaChangeKind::Additive => "additive",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use crate::{
        CliCommand, CommandFailure, OutputFormat, default_workspace_snapshot, execute, parse_args,
    };

    fn unique_tmp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("orion-cli-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn regen_check_passes_when_clean_and_fails_on_drift() {
        let dir = unique_tmp("regen-check");
        let dir_str = dir.to_str().expect("utf8 path");
        let (gen_cmd, _) = parse_args(&["gen", "billing", dir_str]).expect("parse gen");
        let mut out = Vec::new();
        execute(&gen_cmd, OutputFormat::Text, &default_workspace_snapshot(), &mut out)
            .expect("gen billing");

        let (check_cmd, fmt) =
            parse_args(&["regen", "billing", dir_str, "--check", "--output=json"])
                .expect("parse regen --check");
        assert!(matches!(check_cmd, CliCommand::RegenCheck { .. }));
        let mut clean_out = Vec::new();
        execute(&check_cmd, fmt, &default_workspace_snapshot(), &mut clean_out)
            .expect("clean regen check");
        let clean_text = String::from_utf8(clean_out).expect("utf8");
        assert!(clean_text.contains("\"clean\":true"), "clean json: {clean_text}");

        // Tamper one generated file and re-run --check
        let mod_rs = dir.join("billing").join("mod.rs");
        std::fs::write(&mod_rs, "// tampered\n").expect("tamper mod.rs");
        let mut drift_out = Vec::new();
        let err = execute(&check_cmd, fmt, &default_workspace_snapshot(), &mut drift_out)
            .expect_err("drifted regen check must fail");
        assert!(matches!(err, CommandFailure::RegenDrift(1)));
        let drift_text = String::from_utf8(drift_out).expect("utf8");
        assert!(drift_text.contains("\"clean\":false"), "drift json: {drift_text}");
        assert!(drift_text.contains("modified"), "drift kind: {drift_text}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn schema_diff_accepts_additive_and_rejects_breaking() {
        let dir = unique_tmp("schema-diff");
        let base = dir.join("base.json");
        let additive = dir.join("additive.json");
        let breaking = dir.join("breaking.json");
        std::fs::write(&base, r#"{"paths":{"/v1/orders":{}}}"#).expect("write base");
        std::fs::write(&additive, r#"{"paths":{"/v1/orders":{},"/v1/items":{}}}"#)
            .expect("write additive");
        std::fs::write(&breaking, r#"{"paths":{"/v1/items":{}}}"#).expect("write breaking");

        let base_s = base.to_str().expect("utf8");
        let add_s = additive.to_str().expect("utf8");
        let brk_s = breaking.to_str().expect("utf8");

        let (add_cmd, add_fmt) =
            parse_args(&["schema-diff", add_s, "--against", base_s, "--output=json"])
                .expect("parse additive");
        assert!(matches!(add_cmd, CliCommand::SchemaDiff { .. }));
        let mut add_out = Vec::new();
        execute(&add_cmd, add_fmt, &default_workspace_snapshot(), &mut add_out)
            .expect("additive diff succeeds");
        let add_txt = String::from_utf8(add_out).expect("utf8");
        assert!(add_txt.contains("\"breaking\":false"), "additive json: {add_txt}");
        assert!(add_txt.contains("/v1/items"), "added path: {add_txt}");

        let (brk_cmd, brk_fmt) =
            parse_args(&["schema-diff", brk_s, "--against", base_s]).expect("parse breaking");
        let mut brk_out = Vec::new();
        let err = execute(&brk_cmd, brk_fmt, &default_workspace_snapshot(), &mut brk_out)
            .expect_err("breaking diff fails");
        assert!(matches!(err, CommandFailure::BreakingSchemaChanges(1)));
        let brk_txt = String::from_utf8(brk_out).expect("utf8");
        assert!(brk_txt.contains("[breaking] /v1/orders"), "breaking text: {brk_txt}");

        assert!(parse_args(&["version", "--check"]).is_err());
        assert!(parse_args(&["version", "--against", base_s]).is_err());
        assert!(parse_args(&["schema-diff", add_s]).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn model_command_renders_entities_from_ddl_file() {
        let dir = unique_tmp("model");
        let ddl_path = dir.join("schema.sql");
        std::fs::write(
            &ddl_path,
            "CREATE TABLE orders (id BIGINT PRIMARY KEY, total DECIMAL(10, 2) NOT NULL, note TEXT);",
        )
        .expect("write ddl");
        let ddl_str = ddl_path.to_str().expect("utf8 path");
        let (cmd, _fmt) = parse_args(&["model", ddl_str]).expect("parse model");
        assert!(matches!(cmd, CliCommand::Model { .. }));
        let mut out = Vec::new();
        execute(&cmd, OutputFormat::Text, &default_workspace_snapshot(), &mut out)
            .expect("exec model");
        let text = String::from_utf8(out).expect("utf8");
        assert!(text.contains("pub struct Orders {"), "entity rendered: {text}");
        assert!(text.contains("pub id: i64,"), "pk field: {text}");
        assert!(text.contains("pub note: Option<String>,"), "nullable field: {text}");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(parse_args(&["model"]).is_err(), "model requires a schema path");
    }
}
