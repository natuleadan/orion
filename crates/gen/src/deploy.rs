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
        "FROM rust:1.85-slim AS builder\n\
         WORKDIR /app\n\
         COPY . .\n\
         RUN cargo build --release --bin {service}\n\
         \n\
         FROM gcr.io/distroless/cc-debian12\n\
         WORKDIR /app\n\
         COPY --from=builder /app/target/release/{service} /usr/local/bin/{service}\n\
         EXPOSE {p}\n\
         USER nonroot:nonroot\n\
         ENTRYPOINT [\"/usr/local/bin/{service}\"]\n"
    ))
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
    validate_service_label(service)?;
    validate_image_ref(image)?;
    let p = port.max(1);
    let r = replicas.max(1);
    Ok(format!(
        "# Requires the service to expose /startupz, /livez and /readyz (for example via with_kube_probes).\n\
         apiVersion: apps/v1\n\
         kind: Deployment\n\
         metadata:\n\
         \x20 name: {service}\n\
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
         \x20           - containerPort: {p}\n\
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
         \x20 name: {service}\n\
         spec:\n\
         \x20 selector:\n\
         \x20   app: {service}\n\
         \x20 ports:\n\
         \x20   - port: {p}\n\
         \x20     targetPort: {p}\n"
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
    use super::{render_dockerfile, render_k8s_cronjob, render_k8s_manifests};

    #[test]
    fn renders_valid_docker_and_k8s_manifests_and_rejects_injection() {
        let df = render_dockerfile("orders-api", 8080).expect("dockerfile");
        assert!(df.contains("EXPOSE 8080") && df.contains("/usr/local/bin/orders-api"));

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
    }
}
