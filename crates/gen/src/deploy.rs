//! Opt-in container (`Dockerfile`) and Kubernetes manifest renderers.

use crate::GenError;

/// Validates a container/Kubernetes RFC 1123 service label (`[a-z0-9-]`, 1..=63 chars).
fn validate_service_label(service: &str) -> Result<(), GenError> {
    let valid = !service.is_empty()
        && service.len() <= 63
        && service
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !service.starts_with('-')
        && !service.ends_with('-');
    if !valid {
        return Err(GenError::InvalidDomainName(service.to_owned()));
    }
    Ok(())
}

/// Validates an OCI image reference (non-empty, ASCII printable, no whitespace or quotes).
fn validate_image_ref(image: &str) -> Result<(), GenError> {
    let valid = !image.is_empty()
        && image.len() <= 255
        && image
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\'' && b != b'`' && b != b'\\');
    if !valid {
        return Err(GenError::InvalidRoutePrefix(image.to_owned()));
    }
    Ok(())
}

/// Renders a deterministic multi-stage distroless `Dockerfile` for `service` exposing `port`.
///
/// # Errors
///
/// Returns [`GenError::InvalidDomainName`] if `service` is not a valid lowercase label.
pub fn render_dockerfile(service: &str, port: u16) -> Result<String, GenError> {
    validate_service_label(service)?;
    let p = port.max(1);
    Ok(format!(
        "FROM rust:1.88-slim AS builder\n\
         WORKDIR /app\n\
         COPY . .\n\
         RUN cargo build --release --bin {service}\n\
         RUN strip /app/target/release/{service}\n\
         \n\
         FROM gcr.io/distroless/cc-debian12\n\
         WORKDIR /app\n\
         COPY --from=builder /app/target/release/{service} /usr/local/bin/{service}\n\
         EXPOSE {p}\n\
         USER nonroot:nonroot\n\
         ENTRYPOINT [\"/usr/local/bin/{service}\"]\n"
    ))
}

/// Renders a Dockerfile for a binary that lives in a nested workspace
/// reached through `manifest_path` relative to the build context root
/// (for example `examples/Cargo.toml`). The default
/// [`render_dockerfile`] form is unchanged. The manifest must be the
/// root manifest of its workspace using the default `target/` layout;
/// member manifests under a differently rooted workspace or custom
/// target directories are not derived.
///
/// # Errors
///
/// Returns [`GenError::InvalidManifestValue`] for absolute paths,
/// parent or empty segments, whitespace or control characters, or a
/// target that is not a `Cargo.toml` manifest, and
/// [`GenError::InvalidDomainName`] if `service` is not a valid lowercase label.
pub fn render_dockerfile_with_manifest_path(
    service: &str,
    port: u16,
    manifest_path: &str,
) -> Result<String, GenError> {
    validate_service_label(service)?;
    let parent = validate_manifest_path(manifest_path)?;
    let p = port.max(1);
    let target_dir = if parent.is_empty() { "target".to_owned() } else { format!("{parent}/target") };
    Ok(format!(
        "FROM rust:1.88-slim AS builder\n\
         WORKDIR /app\n\
         COPY . .\n\
         RUN cargo build --release --manifest-path {manifest_path} --bin {service}\n\
         RUN strip /app/{target_dir}/release/{service}\n\
         \n\
         FROM gcr.io/distroless/cc-debian12\n\
         WORKDIR /app\n\
         COPY --from=builder /app/{target_dir}/release/{service} /usr/local/bin/{service}\n\
         EXPOSE {p}\n\
         USER nonroot:nonroot\n\
         ENTRYPOINT [\"/usr/local/bin/{service}\"]\n"
    ))
}

fn validate_manifest_path(path: &str) -> Result<String, GenError> {
    let invalid = || GenError::InvalidManifestValue(path.to_owned());
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path.chars().any(|character| character.is_whitespace() || character.is_control())
    {
        return Err(invalid());
    }
    let parent = if path == "Cargo.toml" {
        return Ok(String::new());
    } else if let Some(parent) = path.strip_suffix("/Cargo.toml") {
        parent
    } else {
        return Err(invalid());
    };
    if parent.split('/').any(|segment| {
        segment.is_empty()
            || segment == "."
            || segment == ".."
            || segment.starts_with('-')
            || !segment
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-'))
    }) {
        return Err(invalid());
    }
    Ok(parent.to_owned())
}

/// Optional container resource requirements rendered from validated quantities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceRequirements {
    /// CPU request quantity (`250m` or `2`).
    pub cpu_request: String,
    /// CPU limit quantity.
    pub cpu_limit: String,
    /// Memory request quantity (`512Mi`, `1Gi`, or plain bytes).
    pub memory_request: String,
    /// Memory limit quantity.
    pub memory_limit: String,
}

/// Optional CPU-driven `HorizontalPodAutoscaler` parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HpaSpec {
    /// Minimum replica count (at least 1).
    pub min_replicas: u32,
    /// Maximum replica count (at least `min_replicas`).
    pub max_replicas: u32,
    /// Target average CPU utilization percent (`1..=100`).
    pub target_cpu_percent: u8,
}

/// Optional extras for [`render_k8s_manifests_with_options`]; all off by default.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct K8sManifestOptions {
    /// Namespace label applied to every rendered object.
    pub namespace: Option<String>,
    /// Container resource requirements.
    pub resources: Option<ResourceRequirements>,
    /// `HorizontalPodAutoscaler` appended after the Service.
    pub hpa: Option<HpaSpec>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuantityKind {
    Cpu,
    Memory,
}

fn validate_quantity(value: &str, kind: QuantityKind) -> Result<(), GenError> {
    let digits_end = value.find(|c: char| !c.is_ascii_digit()).unwrap_or(value.len());
    let (digits, suffix) = value.split_at(digits_end);
    let suffix_ok = match kind {
        QuantityKind::Memory => matches!(suffix, "" | "Ki" | "Mi" | "Gi" | "Ti"),
        QuantityKind::Cpu => matches!(suffix, "" | "m"),
    };
    if digits.is_empty() || !suffix_ok || value.len() > 16 {
        return Err(GenError::InvalidManifestValue(value.to_owned()));
    }
    Ok(())
}

fn validate_options(options: &K8sManifestOptions) -> Result<(), GenError> {
    if let Some(namespace) = &options.namespace {
        validate_service_label(namespace)
            .map_err(|_err| GenError::InvalidManifestValue(namespace.clone()))?;
    }
    if let Some(resources) = &options.resources {
        validate_quantity(&resources.cpu_request, QuantityKind::Cpu)?;
        validate_quantity(&resources.cpu_limit, QuantityKind::Cpu)?;
        validate_quantity(&resources.memory_request, QuantityKind::Memory)?;
        validate_quantity(&resources.memory_limit, QuantityKind::Memory)?;
    }
    if let Some(hpa) = &options.hpa
        && (hpa.min_replicas == 0 || hpa.max_replicas < hpa.min_replicas || hpa.max_replicas > 1_000 || hpa.target_cpu_percent == 0 || hpa.target_cpu_percent > 100)
    {
        return Err(GenError::InvalidManifestValue(format!(
            "hpa {}..={} @{}%",
            hpa.min_replicas, hpa.max_replicas, hpa.target_cpu_percent
        )));
    }
    Ok(())
}

/// Renders a deterministic Kubernetes `Deployment` (with `/startupz`, `/livez`, `/readyz` probes)
/// plus a `ClusterIP` `Service` for `service`. The probes presuppose the service exposes them
/// (for example via `AppBuilder::with_kube_probes`); drain happens in process on `SIGTERM`.
///
/// # Errors
///
/// Returns [`GenError`] if `service` or `image` fails validation.
pub fn render_k8s_manifests(
    service: &str,
    image: &str,
    port: u16,
    replicas: u16,
) -> Result<String, GenError> {
    render_k8s_manifests_with_options(service, image, port, replicas, &K8sManifestOptions::default())
}

/// Renders the Kubernetes manifests plus any enabled [`K8sManifestOptions`].
///
/// # Errors
///
/// Returns [`GenError`] if `service`, `image`, or an option value fails validation.
pub fn render_k8s_manifests_with_options(
    service: &str,
    image: &str,
    port: u16,
    replicas: u16,
    options: &K8sManifestOptions,
) -> Result<String, GenError> {
    validate_service_label(service)?;
    validate_image_ref(image)?;
    validate_options(options)?;
    let p = port.max(1);
    let r = replicas.max(1);
    let namespace_line = options.namespace.as_ref().map_or_else(String::new, |namespace| {
        format!("\n\x20 namespace: {namespace}")
    });
    let resources_block = options.resources.as_ref().map_or_else(String::new, |resources| {
        use std::fmt::Write as _;
        let mut block = String::new();
        let _ignored = writeln!(block, "\n          resources:");
        let _ignored = writeln!(block, "            requests:");
        let _ignored = writeln!(block, "              cpu: \"{}\"", resources.cpu_request);
        let _ignored = writeln!(block, "              memory: \"{}\"", resources.memory_request);
        let _ignored = writeln!(block, "            limits:");
        let _ignored = writeln!(block, "              cpu: \"{}\"", resources.cpu_limit);
        let _ignored = write!(block, "              memory: \"{}\"", resources.memory_limit);
        block
    });
    let hpa_namespace_line = options.namespace.as_ref().map_or_else(String::new, |namespace| {
        format!("\n  namespace: {namespace}")
    });
    let hpa_block = options.hpa.as_ref().map_or_else(String::new, |hpa| {
        use std::fmt::Write as _;
        let mut block = String::from("\n---\napiVersion: autoscaling/v2\nkind: HorizontalPodAutoscaler\nmetadata:\n");
        let _ignored = writeln!(block, "  name: {service}{hpa_namespace_line}");
        let _ignored = writeln!(block, "spec:");
        let _ignored = writeln!(block, "  scaleTargetRef:");
        let _ignored = writeln!(block, "    apiVersion: apps/v1");
        let _ignored = writeln!(block, "    kind: Deployment");
        let _ignored = writeln!(block, "    name: {service}");
        let _ignored = writeln!(block, "  minReplicas: {}", hpa.min_replicas);
        let _ignored = writeln!(block, "  maxReplicas: {}", hpa.max_replicas);
        let _ignored = writeln!(block, "  metrics:");
        let _ignored = writeln!(block, "    - type: Resource");
        let _ignored = writeln!(block, "      resource:");
        let _ignored = writeln!(block, "        name: cpu");
        let _ignored = writeln!(block, "        target:");
        let _ignored = writeln!(block, "          type: Utilization");
        let _ignored = writeln!(block, "          averageUtilization: {}", hpa.target_cpu_percent);
        block
    });
    Ok(format!(
        "# Requires the service to expose /startupz, /livez and /readyz (for example via with_kube_probes).\n\
         apiVersion: apps/v1\n\
         kind: Deployment\n\
         metadata:\n\
         \x20 name: {service}{namespace_line}\n\
         spec:\n\
         \x20 replicas: {r}\n\
         \x20 selector:\n\
         \x20   matchLabels:\n\
         \x20     app: {service}\n\
         \x20 template:\n\
         \x20   metadata:\n\
         \x20     labels:\n\
         \x20       app: {service}\n\
         \x20   spec:\n\
         \x20     terminationGracePeriodSeconds: 30\n\
         \x20     containers:\n\
         \x20       - name: {service}\n\
         \x20         image: \"{image}\"\n\
         \x20         ports:\n\
         \x20           - containerPort: {p}{resources_block}\n\
         \x20         startupProbe:\n\
         \x20           httpGet:\n\
         \x20             path: /startupz\n\
         \x20             port: {p}\n\
         \x20           failureThreshold: 30\n\
         \x20           periodSeconds: 2\n\
         \x20         livenessProbe:\n\
         \x20           httpGet:\n\
         \x20             path: /livez\n\
         \x20             port: {p}\n\
         \x20           periodSeconds: 10\n\
         \x20         readinessProbe:\n\
         \x20           httpGet:\n\
         \x20             path: /readyz\n\
         \x20             port: {p}\n\
         \x20           periodSeconds: 5\n\
         \x20         # Drain runs in-process on SIGTERM; no shell hook is needed.\n\
         ---\n\
         apiVersion: v1\n\
         kind: Service\n\
         metadata:\n\
         \x20 name: {service}{namespace_line}\n\
         spec:\n\
         \x20 selector:\n\
         \x20   app: {service}\n\
         \x20 ports:\n\
         \x20   - port: {p}\n\
         \x20     targetPort: {p}\n{hpa_block}"
    ))
}

/// Renders a deterministic Kubernetes `batch/v1` ``CronJob`` manifest.
///
/// # Errors
///
/// Returns [`GenError`] if `name`, `schedule`, or `image` fails validation.
pub fn render_k8s_cronjob(
    name: &str,
    schedule: &str,
    image: &str,
) -> Result<String, GenError> {
    validate_service_label(name)?;
    validate_image_ref(image)?;
    let sched_ok = !schedule.is_empty()
        && schedule.len() <= 64
        && schedule
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'*' | b'/' | b',' | b'-'));
    if !sched_ok {
        return Err(GenError::InvalidRoutePrefix(schedule.to_owned()));
    }
    Ok(format!(
        "apiVersion: batch/v1\n\
         kind: CronJob\n\
         metadata:\n\
         \x20 name: {name}\n\
         spec:\n\
         \x20 schedule: \"{schedule}\"\n\
         \x20 concurrencyPolicy: Forbid\n\
         \x20 jobTemplate:\n\
         \x20   spec:\n\
         \x20     template:\n\
         \x20       spec:\n\
         \x20         restartPolicy: OnFailure\n\
         \x20         containers:\n\
         \x20           - name: {name}\n\
         \x20             image: \"{image}\"\n"
    ))
}

#[cfg(test)]
mod tests {
    use super::{
        HpaSpec, K8sManifestOptions, ResourceRequirements, render_dockerfile,
        render_dockerfile_with_manifest_path,
        render_k8s_cronjob, render_k8s_manifests, render_k8s_manifests_with_options,
    };

    #[test]
    fn renders_valid_docker_and_k8s_manifests_and_rejects_injection() {
        let df = render_dockerfile("orders-api", 8080).expect("dockerfile");
        assert!(df.contains("EXPOSE 8080") && df.contains("/usr/local/bin/orders-api"));
        assert!(df.contains("FROM rust:1.88-slim"), "builder pin compiles edition 2024 let-chains: {df}");
        assert!(df.contains("RUN strip /app/target/release/orders-api"), "binary stripped before copy: {df}");
        let df_nested = render_dockerfile_with_manifest_path("orders-api", 8080, "examples/Cargo.toml")
            .expect("nested dockerfile");
        assert!(
            df_nested.contains("--manifest-path examples/Cargo.toml")
                && df_nested.contains("/app/examples/target/release/orders-api"),
            "nested workspace build path: {df_nested}"
        );
        assert!(render_dockerfile_with_manifest_path("orders-api", 8080, "../Cargo.toml").is_err());
        assert!(render_dockerfile_with_manifest_path("orders-api", 8080, "/abs/Cargo.toml").is_err());
        assert!(render_dockerfile_with_manifest_path("orders-api", 8080, "examples/not-a-manifest.toml").is_err());

        let k8s = render_k8s_manifests("orders-api", "ghcr.io/example/orders:v1", 8080, 3)
            .expect("k8s");
        assert!(k8s.contains("path: /startupz") && k8s.contains("replicas: 3"));

        let cj = render_k8s_cronjob("nightly-cleanup", "0 2 * * *", "ghcr.io/example/job:v1")
            .expect("cronjob");
        assert!(cj.contains("kind: CronJob") && cj.contains("0 2 * * *"));

        assert!(render_dockerfile("bad;rm", 8080).is_err());
        assert!(render_k8s_manifests("orders-api", "bad\"image", 8080, 1).is_err());
        assert!(render_k8s_manifests("orders-api", "bad\\image", 8080, 1).is_err());
        assert!(render_k8s_cronjob("nightly-cleanup", "0 * * * *\n", "img:1").is_err());
        assert!(df_nested.contains("FROM rust:1.88-slim"), "variant pin matches default: {df_nested}");
        assert!(df_nested.contains("RUN strip /app/examples/target/release/orders-api"), "nested binary stripped: {df_nested}");
        for bad_path in [
            "x;id>/tmp/pwned;true/Cargo.toml",
            "$(touch${IFS}/tmp/pwn)/Cargo.toml",
            "a`id`/Cargo.toml",
            "*/Cargo.toml",
            "~/Cargo.toml",
            "-foo/Cargo.toml",
            "%2e%2e/Cargo.toml",
            "examples//Cargo.toml",
            "./Cargo.toml",
            "examples/Cargo.toml/",
            "examples/Cargo.toml ",
            "examples\\Cargo.toml",
            "",
        ] {
            assert!(
                render_dockerfile_with_manifest_path("orders-api", 8080, bad_path).is_err(),
                "manifest path rejected: {bad_path:?}"
            );
        }
        let df_root = render_dockerfile_with_manifest_path("orders-api", 8080, "Cargo.toml").expect("root manifest");
        assert!(df_root.contains("/app/target/release/orders-api"), "root target path: {df_root}");
    }

    #[test]
    fn k8s_options_render_namespace_resources_and_hpa_and_reject_injection() {
        let options = K8sManifestOptions {
            namespace: Some(String::from("payments")),
            resources: Some(ResourceRequirements {
                cpu_request: String::from("250m"),
                cpu_limit: String::from("500m"),
                memory_request: String::from("512Mi"),
                memory_limit: String::from("1Gi"),
            }),
            hpa: Some(HpaSpec { min_replicas: 2, max_replicas: 9, target_cpu_percent: 70 }),
        };
        let rendered = render_k8s_manifests_with_options("orders-api", "img:1", 8080, 2, &options)
            .expect("options render");
        assert_eq!(rendered.matches("namespace: payments").count(), 3, "every object namespaced: {rendered}");
        assert!(rendered.contains("cpu: \"250m\""), "cpu request: {rendered}");
        assert!(rendered.contains("memory: \"1Gi\""), "memory limit: {rendered}");
        assert!(rendered.contains("kind: HorizontalPodAutoscaler"), "hpa kind: {rendered}");
        assert!(rendered.contains("maxReplicas: 9"), "hpa max: {rendered}");
        assert!(rendered.contains("averageUtilization: 70"), "hpa target: {rendered}");
        assert!(
            rendered.contains("\n          resources:\n            requests:\n              cpu: \"250m\""),
            "resources block indent is exact: {rendered}"
        );
        assert!(
            rendered.contains("apiVersion: autoscaling/v2\nkind: HorizontalPodAutoscaler\nmetadata:\n  name: orders-api\n  namespace: payments\nspec:\n  scaleTargetRef:"),
            "hpa document structure is exact: {rendered}"
        );

        let plain = render_k8s_manifests("orders-api", "img:1", 8080, 2).expect("plain render");
        assert!(!plain.contains("namespace:"), "default render has no namespace: {plain}");
        assert!(!plain.contains("HorizontalPodAutoscaler"), "default render has no hpa: {plain}");

        let bad_ns = K8sManifestOptions { namespace: Some(String::from("Bad NS")), ..K8sManifestOptions::default() };
        assert!(render_k8s_manifests_with_options("orders-api", "img:1", 8080, 1, &bad_ns).is_err(), "namespace injection rejected");
        let bad_qty = K8sManifestOptions {
            resources: Some(ResourceRequirements {
                cpu_request: String::from("250m\n evil"),
                cpu_limit: String::from("1"),
                memory_request: String::from("1Gi"),
                memory_limit: String::from("2Gi"),
            }),
            ..K8sManifestOptions::default()
        };
        assert!(render_k8s_manifests_with_options("orders-api", "img:1", 8080, 1, &bad_qty).is_err(), "quantity injection rejected");
        let bad_hpa = K8sManifestOptions {
            hpa: Some(HpaSpec { min_replicas: 5, max_replicas: 2, target_cpu_percent: 50 }),
            ..K8sManifestOptions::default()
        };
        assert!(render_k8s_manifests_with_options("orders-api", "img:1", 8080, 1, &bad_hpa).is_err(), "inverted hpa range rejected");
    }
}
