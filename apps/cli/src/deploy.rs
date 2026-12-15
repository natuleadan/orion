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
    },
    /// Kubernetes ``CronJob`` YAML manifest.
    CronJob {
        /// `CronJob` name.
        name: String,
        /// Cron schedule expression.
        schedule: String,
        /// Container image reference.
        image: String,
    },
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
    let rendered = match target {
        DeployTarget::Docker { service, port } => render_dockerfile(service, *port)?,
        DeployTarget::Kube { service, image, port, replicas } => {
            render_k8s_manifests(service, image, *port, *replicas)?
        }
        DeployTarget::CronJob { name, schedule, image } => {
            render_k8s_cronjob(name, schedule, image)?
        }
    };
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
