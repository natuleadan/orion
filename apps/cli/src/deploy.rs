//! Opt-in `docker` and `kube` CLI manifest subcommands.

use std::io::Write;

use orion_gen::{render_dockerfile, render_k8s_cronjob, render_k8s_manifests};

use crate::{CommandFailure, OutputFormat, escape_json_str};

/// Parsed opt-in deployment manifest target.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeployTarget {
    /// Multi-stage distroless `Dockerfile`.
    Docker {
        /// Service binary/container name.
        service: String,
        /// Exposed port.
        port: u16,
        /// Optional file the rendered manifest is written to instead of stdout.
        output_file: Option<String>,
    },
    /// Kubernetes `Deployment` and `Service` YAML manifests.
    Kube {
        /// Service name.
        service: String,
        /// Container image reference.
        image: String,
        /// Container/service port.
        port: u16,
        /// Desired replica count.
        replicas: u16,
        /// Optional file the rendered manifest is written to instead of stdout.
        output_file: Option<String>,
    },
    /// Kubernetes ``CronJob`` YAML manifest.
    CronJob {
        /// `CronJob` name.
        name: String,
        /// Cron schedule expression.
        schedule: String,
        /// Container image reference.
        image: String,
        /// Optional file the rendered manifest is written to instead of stdout.
        output_file: Option<String>,
    },
}

impl DeployTarget {
    /// Sets the file the rendered manifest is written to instead of stdout.
    #[must_use]
    pub fn with_output_file(mut self, path: impl Into<String>) -> Self {
        let path = Some(path.into());
        match &mut self {
            Self::Docker { output_file, .. }
            | Self::Kube { output_file, .. }
            | Self::CronJob { output_file, .. } => *output_file = path,
        }
        self
    }

    /// Returns the output file path when one was configured.
    #[must_use]
    pub fn output_file(&self) -> Option<&str> {
        match self {
            Self::Docker { output_file, .. }
            | Self::Kube { output_file, .. }
            | Self::CronJob { output_file, .. } => output_file.as_deref(),
        }
    }
}

/// Parses `docker` or `kube` positional arguments.
///
/// # Errors
///
/// Returns [`CommandFailure::InvalidFlag`] on missing service/image or invalid numeric port/replicas.
pub fn parse_deploy(cmd: &str, positional: &[&str]) -> Result<DeployTarget, CommandFailure> {
    match cmd {
        "docker" => {
            let service = positional
                .get(1)
                .copied()
                .ok_or_else(|| CommandFailure::InvalidFlag("docker requires <service> [port]".to_owned()))?;
            let port = parse_u16_opt(positional.get(2).copied(), 8080, "port")?;
            Ok(DeployTarget::Docker {
                service: service.to_owned(),
                port,
                output_file: None,
            })
        }
        "kube" => {
            let service = positional
                .get(1)
                .copied()
                .ok_or_else(|| CommandFailure::InvalidFlag("kube requires <service> <image> [port] [replicas]".to_owned()))?;
            let image = positional
                .get(2)
                .copied()
                .ok_or_else(|| CommandFailure::InvalidFlag("kube requires <service> <image>".to_owned()))?;
            let port = parse_u16_opt(positional.get(3).copied(), 8080, "port")?;
            let replicas = parse_u16_opt(positional.get(4).copied(), 2, "replicas")?;
            Ok(DeployTarget::Kube {
                service: service.to_owned(),
                image: image.to_owned(),
                port,
                replicas,
                output_file: None,
            })
        }
        "cronjob" => {
            let name = positional
                .get(1)
                .copied()
                .ok_or_else(|| CommandFailure::InvalidFlag("cronjob requires <name> <schedule> <image>".to_owned()))?;
            let schedule = positional
                .get(2)
                .copied()
                .ok_or_else(|| CommandFailure::InvalidFlag("cronjob requires <name> <schedule> <image>".to_owned()))?;
            let image = positional
                .get(3)
                .copied()
                .ok_or_else(|| CommandFailure::InvalidFlag("cronjob requires <name> <schedule> <image>".to_owned()))?;
            Ok(DeployTarget::CronJob {
                name: name.to_owned(),
                schedule: schedule.to_owned(),
                image: image.to_owned(),
                output_file: None,
            })
        }
        _ => Err(CommandFailure::UnknownCommand(cmd.to_owned())),
    }
}

/// Renders the requested deployment manifest to `writer`.
///
/// # Errors
///
/// Returns [`CommandFailure`] if rendering or writing fails.
pub fn execute_deploy<W: Write>(
    target: &DeployTarget,
    format: OutputFormat,
    writer: &mut W,
) -> Result<(), CommandFailure> {
    let (rendered, output_file) = match target {
        DeployTarget::Docker { service, port, output_file } => {
            (render_dockerfile(service, *port)?, output_file.clone())
        }
        DeployTarget::Kube { service, image, port, replicas, output_file } => (
            render_k8s_manifests(service, image, *port, *replicas)?,
            output_file.clone(),
        ),
        DeployTarget::CronJob { name, schedule, image, output_file } => {
            (render_k8s_cronjob(name, schedule, image)?, output_file.clone())
        }
    };
    if let Some(path) = &output_file {
        std::fs::write(path, &rendered).map_err(CommandFailure::Io)?;
        writeln!(writer, "wrote {path}")?;
        return Ok(());
    }
    match format {
        OutputFormat::Json => {
            let esc = escape_json_str(&rendered);
            writeln!(writer, "{{\"manifest\":\"{esc}\"}}")?;
        }
        OutputFormat::Text | OutputFormat::Table | OutputFormat::Dot => {
            write!(writer, "{rendered}")?;
        }
    }
    Ok(())
}

fn parse_u16_opt(raw: Option<&str>, default: u16, label: &str) -> Result<u16, CommandFailure> {
    match raw {
        Some(v) => v
            .parse::<u16>()
            .map_err(|_e| CommandFailure::InvalidFlag(format!("invalid {label} '{v}'"))),
        None => Ok(default),
    }
}

#[cfg(test)]
mod tests {
    use crate::{CliCommand, OutputFormat, default_workspace_snapshot, execute, parse_args};

    #[test]
    fn cli_renders_docker_and_kube_manifests_opt_in() {
        let (cmd_d, fmt_d) = parse_args(&["docker", "orders-api", "8080"]).expect("docker");
        assert!(matches!(cmd_d, CliCommand::Deploy(_)));
        let mut out_d = Vec::new();
        execute(&cmd_d, fmt_d, &default_workspace_snapshot(), &mut out_d).expect("exec docker");
        let text_d = String::from_utf8(out_d).expect("utf8");
        assert!(text_d.contains("EXPOSE 8080"));

        let (cmd_k, fmt_k) =
            parse_args(&["kube", "orders-api", "ghcr.io/org/orders:1.0", "8080", "3"]).expect("kube");
        let mut out_k = Vec::new();
        execute(&cmd_k, fmt_k, &default_workspace_snapshot(), &mut out_k).expect("exec kube");
        let text_k = String::from_utf8(out_k).expect("utf8");
        assert!(text_k.contains("path: /readyz") && text_k.contains("replicas: 3"));
        assert_eq!(fmt_k, OutputFormat::Text);
    }
}

#[cfg(test)]
mod file_output_tests {
    use crate::{CliCommand, OutputFormat, default_workspace_snapshot, execute, parse_args};

    #[test]
    fn deploy_file_flag_writes_manifest_to_disk() {
        let dir = std::env::temp_dir().join(format!("orion-cli-deploy-file-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create dir");
        let path = dir.join("Dockerfile");
        let path_str = path.to_str().expect("utf8 path");
        let (cmd, _fmt) = parse_args(&["docker", "orders-api", "8080", "--file", path_str])
            .expect("parse docker --file");
        assert!(matches!(cmd, CliCommand::Deploy(ref target) if target.output_file() == Some(path_str)));
        let mut out = Vec::new();
        execute(&cmd, OutputFormat::Text, &default_workspace_snapshot(), &mut out).expect("exec writes file");
        let written = std::fs::read_to_string(&path).expect("manifest written");
        assert!(written.contains("EXPOSE 8080"), "file holds manifest: {written}");
        assert!(
            String::from_utf8(out).expect("utf8").contains("wrote "),
            "stdout confirms the write instead of dumping the manifest"
        );
        let _ignored = std::fs::remove_dir_all(&dir);

        assert!(
            parse_args(&["routes", "--file", "x.yaml"]).is_err(),
            "--file outside deploy subcommands is rejected"
        );
    }
}
