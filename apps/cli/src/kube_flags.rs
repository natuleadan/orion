//! Raw `--namespace`/`--cpu-*`/`--memory-*`/`--hpa-*` flag values for `kube`.

use orion_gen::{HpaSpec, K8sManifestOptions, ResourceRequirements};

use crate::CommandFailure;

/// Raw `--namespace`/`--cpu-*`/`--memory-*`/`--hpa-*` flag values for `kube`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct KubeFlags {
    pub namespace: Option<String>,
    pub cpu_request: Option<String>,
    pub cpu_limit: Option<String>,
    pub memory_request: Option<String>,
    pub memory_limit: Option<String>,
    pub hpa_min: Option<String>,
    pub hpa_max: Option<String>,
    pub hpa_cpu: Option<String>,
}

impl KubeFlags {
    /// Returns whether any kube flag was supplied.
    pub(crate) fn present(&self) -> bool {
        self.namespace.is_some()
            || self.cpu_request.is_some()
            || self.cpu_limit.is_some()
            || self.memory_request.is_some()
            || self.memory_limit.is_some()
            || self.hpa_min.is_some()
            || self.hpa_max.is_some()
            || self.hpa_cpu.is_some()
    }

    /// Converts the raw values into validated gen options.
    ///
    /// # Errors
    /// Returns [`CommandFailure::InvalidFlag`] when a resource or HPA set is
    /// only partially supplied or a numeric value does not parse.
    pub(crate) fn options(self) -> Result<K8sManifestOptions, CommandFailure> {
        let resources = match (self.cpu_request, self.cpu_limit, self.memory_request, self.memory_limit) {
            (Some(cpu_request), Some(cpu_limit), Some(memory_request), Some(memory_limit)) => {
                Some(ResourceRequirements { cpu_request, cpu_limit, memory_request, memory_limit })
            }
            (None, None, None, None) => None,
            _ => {
                return Err(CommandFailure::InvalidFlag(
                    "kube resource flags require --cpu-request, --cpu-limit, --memory-request, and --memory-limit"
                        .to_owned(),
                ));
            }
        };
        let hpa = match (self.hpa_min, self.hpa_max, self.hpa_cpu) {
            (Some(min), Some(max), Some(cpu)) => {
                let parse_u32 = |raw: String, label: &str| {
                    raw.parse::<u32>()
                        .map_err(|_e| CommandFailure::InvalidFlag(format!("invalid {label} '{raw}'")))
                };
                let target_cpu_percent = cpu
                    .parse::<u8>()
                    .map_err(|_e| CommandFailure::InvalidFlag(format!("invalid hpa-cpu '{cpu}'")))?;
                Some(HpaSpec {
                    min_replicas: parse_u32(min, "hpa-min")?,
                    max_replicas: parse_u32(max, "hpa-max")?,
                    target_cpu_percent,
                })
            }
            (None, None, None) => None,
            _ => {
                return Err(CommandFailure::InvalidFlag(
                    "kube HPA flags require --hpa-min, --hpa-max, and --hpa-cpu".to_owned(),
                ));
            }
        };
        Ok(K8sManifestOptions { namespace: self.namespace, resources, hpa })
    }
}

#[cfg(test)]
mod tests {
    use crate::{default_workspace_snapshot, execute, parse_args};

#[test]
fn kube_flags_render_namespace_resources_and_hpa_and_reject_partial_sets() {
    let (cmd, fmt) = parse_args(&[
        "kube",
        "orders-api",
        "ghcr.io/org/orders:1.0",
        "8080",
        "2",
        "--namespace",
        "staging",
        "--cpu-request",
        "250m",
        "--cpu-limit",
        "500m",
        "--memory-request",
        "512Mi",
        "--memory-limit",
        "1Gi",
        "--hpa-min",
        "2",
        "--hpa-max",
        "6",
        "--hpa-cpu",
        "70",
    ])
    .expect("kube with options");
    let mut out = Vec::new();
    execute(&cmd, fmt, &default_workspace_snapshot(), &mut out).expect("exec kube");
    let yaml = String::from_utf8(out).expect("utf8");
    assert!(yaml.contains("namespace: staging"), "namespace rendered: {yaml}");
    assert!(yaml.contains("cpu: \"250m\"") && yaml.contains("memory: \"1Gi\""), "resources rendered: {yaml}");
    assert!(yaml.contains("HorizontalPodAutoscaler"), "hpa rendered: {yaml}");
    assert!(parse_args(&["docker", "svc", "8080", "--namespace", "staging"]).is_err(), "docker rejects kube flags");
    assert!(parse_args(&["kube", "svc", "img:1", "--cpu-request", "250m"]).is_err(), "partial resource set rejected");
    assert!(parse_args(&["kube", "svc", "img:1", "--hpa-min", "2"]).is_err(), "partial hpa set rejected");
}
}
