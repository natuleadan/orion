//! HTTP benchmark evidence harness (not a CI gate): pipeline
//! A/B and layer micro-benchmarks plus the real TCP loopback
//! keep-alive throughput test. Runs the ignored facade benchmark
//! tests in release mode and surfaces their metric lines.
//! Numbers are machine-local evidence for the closure record
//! only; `validate` never runs this command.

use std::path::Path;
use std::process::Command;

/// Runs one ignored facade benchmark test in release mode and
/// returns its combined output when the test succeeds.
fn run_bench_test(root: &Path, test_name: &str) -> Option<String> {
    let output = Command::new("cargo")
        .args(["test", "-p", "natuleadan-orion-facade", "--release", "--test", test_name, "--", "--ignored", "--nocapture"])
        .current_dir(root)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let mut combined = String::from_utf8_lossy(&output.stdout).into_owned();
    combined.push('\n');
    combined.push_str(&String::from_utf8_lossy(&output.stderr));
    Some(combined)
}

fn surface_lines(text: &str, marker: &str) {
    for line in text.lines() {
        if line.contains(marker) {
            println!("{line}");
        }
    }
}

/// Runs the HTTP benchmarks and reports success when every
/// harness completes and emits its metric lines.
pub(crate) fn bench_http(root: &Path) -> bool {
    let Some(pipeline_output) = run_bench_test(root, "bench_http") else {
        println!("FAIL bench-http: pipeline benchmark test failed");
        return false;
    };
    surface_lines(&pipeline_output, "METRIC");
    if !pipeline_output.contains("METRIC baseline_ops_per_sec") || !pipeline_output.contains("METRIC pipeline_ops_per_sec") {
        println!("FAIL bench-http: metric lines missing");
        return false;
    }
    let Some(layers_output) = run_bench_test(root, "bench_layers") else {
        println!("FAIL bench-http: layer benchmarks failed");
        return false;
    };
    surface_lines(&layers_output, "METRIC");
    if !["METRIC json_ops_per_sec", "METRIC router_ops_per_sec", "METRIC cache_ops_per_sec", "METRIC wire_ops_per_sec"]
        .iter()
        .all(|marker| layers_output.contains(marker))
    {
        println!("FAIL bench-http: layer metric lines missing");
        return false;
    }
    let Some(tcp_output) = run_bench_test(root, "bench_http_tcp") else {
        println!("FAIL bench-http: tcp loopback benchmark failed");
        return false;
    };
    surface_lines(&tcp_output, "ORION_TCP_KEEPALIVE_RPS=");
    tcp_output.contains("ORION_TCP_KEEPALIVE_RPS=")
}
