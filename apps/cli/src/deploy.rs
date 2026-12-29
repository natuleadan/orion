//! Opt-in `docker` and `kube` CLI manifest subcommands.

use std::io::Write;

use orion_gen::{
    HpaSpec, K8sManifestOptions, ResourceRequirements, render_dockerfile,
    render_dockerfile_with_manifest_path, render_k8s_cronjob, render_k8s_manifests_with_options,
};

use crate::kube_flags::KubeFlags;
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
        /// Optional nested-workspace manifest path for the build.
        manifest_path: Option<String>,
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
        /// Optional namespace label (`--namespace`).
        namespace: Option<String>,
        /// Optional container resource requirements (`--cpu-*`/`--memory-*`).
        resources: Option<ResourceRequirements>,
        /// Optional CPU autoscaler parameters (`--hpa-*`).
        hpa: Option<HpaSpec>,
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

    /// Sets namespace, resources, and HPA options (kube targets only).
    ///
    /// `parse_args` rejects the flags outside `kube` before execution; the
    /// `debug_assert` guards internal misuse on other targets.
    #[must_use]
    pub fn with_kube_options(mut self, options: K8sManifestOptions) -> Self {
        match &mut self {
            Self::Kube { namespace, resources, hpa, .. } => {
                *namespace = options.namespace;
                *resources = options.resources;
                *hpa = options.hpa;
            }
            _ => debug_assert!(false, "kube options only apply to kube targets"),
        }
        self
    }

    /// Sets the nested-workspace manifest path (docker targets only).
    ///
    /// Non-docker targets ignore the call; `parse_args` rejects the
    /// flag outside `docker` before execution.
    #[must_use]
    pub fn with_manifest_path(mut self, path: impl Into<String>) -> Self {
        match &mut self {
            Self::Docker { manifest_path, .. } => *manifest_path = Some(path.into()),
            _ => debug_assert!(false, "manifest path only applies to docker targets"),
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
                manifest_path: None,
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
                namespace: None,
                resources: None,
                hpa: None,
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
        DeployTarget::Docker { service, port, manifest_path, output_file } => {
            let rendered = match manifest_path {
                Some(path) => render_dockerfile_with_manifest_path(service, *port, path)?,
                None => render_dockerfile(service, *port)?,
            };
            (rendered, output_file.clone())
        }
        DeployTarget::Kube { service, image, port, replicas, namespace, resources, hpa, output_file } => (
            render_k8s_manifests_with_options(
                service,
                image,
                *port,
                *replicas,
                &K8sManifestOptions {
                    namespace: namespace.clone(),
                    resources: resources.clone(),
                    hpa: *hpa,
                },
            )?,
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

/// Raw arguments split into positional tokens plus flag values.
pub(crate) struct ExtractedFlags<'a> {
    pub(crate) positional: Vec<&'a str>,
    pub(crate) format: OutputFormat,
    pub(crate) output_file: Option<String>,
    pub(crate) manifest_path: Option<String>,
    pub(crate) templates: Option<String>,
    pub(crate) check: bool,
    pub(crate) against: Option<String>,
    pub(crate) kube: KubeFlags,
}

/// Consumes one `--flag value` / `--flag=value` pair when `arg` matches.
fn flag_value(args: &[&str], i: &mut usize, arg: &str, flag: &str) -> Result<Option<String>, CommandFailure> {
    if arg == flag {
        let value = args
            .get(*i + 1)
            .filter(|next| !next.starts_with("--"))
            .ok_or_else(|| CommandFailure::InvalidFlag(format!("{flag} requires a value")))?;
        *i += 2;
        return Ok(Some((*value).to_owned()));
    }
    if let Some(value) = arg.strip_prefix(&format!("{flag}=")) {
        *i += 1;
        return Ok(Some(value.to_owned()));
    }
    Ok(None)
}

/// Splits raw arguments into positional tokens plus `--output`/`--file`/`--manifest-path` values.
///
/// # Errors
/// Returns [`CommandFailure`] when a flag value is missing or `--output` is invalid.
pub(crate) fn extract_flags<'a>(args: &[&'a str]) -> Result<ExtractedFlags<'a>, CommandFailure> {
    let mut format = OutputFormat::Text;
    let mut output_file: Option<String> = None;
    let mut manifest_path: Option<String> = None;
    let mut templates: Option<String> = None;
    let mut check = false;
    let mut against: Option<String> = None;
    let mut kube = KubeFlags::default();
    let mut positional = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i];
        if let Some(value) = flag_value(args, &mut i, arg, "--namespace")? {
            kube.namespace = Some(value);
            continue;
        }
        if let Some(value) = flag_value(args, &mut i, arg, "--cpu-request")? {
            kube.cpu_request = Some(value);
            continue;
        }
        if let Some(value) = flag_value(args, &mut i, arg, "--cpu-limit")? {
            kube.cpu_limit = Some(value);
            continue;
        }
        if let Some(value) = flag_value(args, &mut i, arg, "--memory-request")? {
            kube.memory_request = Some(value);
            continue;
        }
        if let Some(value) = flag_value(args, &mut i, arg, "--memory-limit")? {
            kube.memory_limit = Some(value);
            continue;
        }
        if let Some(value) = flag_value(args, &mut i, arg, "--hpa-min")? {
            kube.hpa_min = Some(value);
            continue;
        }
        if let Some(value) = flag_value(args, &mut i, arg, "--hpa-max")? {
            kube.hpa_max = Some(value);
            continue;
        }
        if let Some(value) = flag_value(args, &mut i, arg, "--hpa-cpu")? {
            kube.hpa_cpu = Some(value);
            continue;
        }
        if arg == "--output" {
            let Some(val) = args.get(i + 1) else {
                return Err(CommandFailure::InvalidFlag("--output requires a value".to_owned()));
            };
            format = OutputFormat::parse(val)?;
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--output=") {
            format = OutputFormat::parse(val)?;
            i += 1;
        } else if arg == "--file" {
            let Some(val) = args.get(i + 1) else {
                return Err(CommandFailure::InvalidFlag("--file requires a value".to_owned()));
            };
            output_file = Some((*val).to_owned());
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--file=") {
            output_file = Some(val.to_owned());
            i += 1;
        } else if arg == "--manifest-path" {
            let Some(val) = args.get(i + 1) else {
                return Err(CommandFailure::InvalidFlag("--manifest-path requires a value".to_owned()));
            };
            manifest_path = Some((*val).to_owned());
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--manifest-path=") {
            manifest_path = Some(val.to_owned());
            i += 1;
        } else if arg == "--templates" {
            let Some(val) = args.get(i + 1) else {
                return Err(CommandFailure::InvalidFlag("--templates requires a value".to_owned()));
            };
            templates = Some((*val).to_owned());
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--templates=") {
            templates = Some(val.to_owned());
            i += 1;
        } else if arg == "--check" {
            check = true;
            i += 1;
        } else if let Some(value) = flag_value(args, &mut i, arg, "--against")? {
            against = Some(value);
        } else {
            positional.push(arg);
            i += 1;
        }
    }
    Ok(ExtractedFlags {
        positional,
        format,
        output_file,
        manifest_path,
        templates,
        check,
        against,
        kube,
    })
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
        let (cmd_m, fmt_m) = parse_args(&["docker", "orders-api", "8080", "--manifest-path", "examples/Cargo.toml"])
            .expect("docker manifest-path");
        let mut out_m = Vec::new();
        execute(&cmd_m, fmt_m, &default_workspace_snapshot(), &mut out_m).expect("exec docker manifest-path");
        let text_m = String::from_utf8(out_m).expect("utf8");
        assert!(text_m.contains("--manifest-path examples/Cargo.toml"), "nested build: {text_m}");
        let (cmd_eq, fmt_eq) =
            parse_args(&["docker", "orders-api", "8080", "--manifest-path=examples/Cargo.toml"]).expect("eq form");
        let mut out_eq = Vec::new();
        execute(&cmd_eq, fmt_eq, &default_workspace_snapshot(), &mut out_eq).expect("exec eq form");
        assert!(String::from_utf8(out_eq).expect("utf8").contains("--manifest-path examples/Cargo.toml"));
        assert!(parse_args(&["routes", "--manifest-path", "examples/Cargo.toml"]).is_err(), "routes rejects flag");
        assert!(
            parse_args(&["kube", "orders-api", "img:1", "--manifest-path", "examples/Cargo.toml"]).is_err(),
            "kube rejects flag"
        );
        assert!(
            parse_args(&["cronjob", "nightly", "0 2 * * *", "img:1", "--manifest-path", "examples/Cargo.toml"])
                .is_err(),
            "cronjob rejects flag"
        );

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

    #[test]
    fn gen_templates_flag_generates_with_override_and_rejects_other_commands() {
        let root = std::env::temp_dir().join(format!("orion-cli-templates-{}", std::process::id()));
        let templates_dir = root.join("templates");
        let out_dir = root.join("out");
        std::fs::create_dir_all(&templates_dir).expect("create templates dir");
        std::fs::write(templates_dir.join("entity.rs"), "// marker __PASCAL__\n").expect("write override");
        let templates_str = templates_dir.to_str().expect("utf8 path").to_owned();
        let out_str = out_dir.to_str().expect("utf8 path").to_owned();

        let (cmd, _fmt) = parse_args(&["gen", "orders", &out_str, "--templates", &templates_str])
            .expect("parse gen with templates");
        let mut out = Vec::new();
        execute(&cmd, OutputFormat::Text, &default_workspace_snapshot(), &mut out).expect("exec gen");
        let entity = std::fs::read_to_string(out_dir.join("orders").join("entity.rs")).expect("entity file");
        assert!(entity.contains("marker Orders"), "override applied with substitution: {entity}");

        assert!(
            parse_args(&["routes", "--templates", &templates_str]).is_err(),
            "routes rejects the templates flag"
        );
        assert!(
            parse_args(&["gen", "app", "myapp", "--templates", &templates_str]).is_err(),
            "gen app rejects the templates flag"
        );

        let (regen_cmd, _fmt) = parse_args(&["regen", "orders", &out_str, "--templates", &templates_str])
            .expect("parse regen with templates");
        let mut regen_out = Vec::new();
        execute(&regen_cmd, OutputFormat::Text, &default_workspace_snapshot(), &mut regen_out)
            .expect("exec regen");
        let regenerated = std::fs::read_to_string(out_dir.join("orders").join("entity.rs"))
            .expect("regenerated entity file");
        assert!(regenerated.contains("marker Orders"), "regen applies overrides: {regenerated}");
        let _ignored = std::fs::remove_dir_all(&root);
    }


}
