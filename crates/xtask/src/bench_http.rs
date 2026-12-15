//! HTTP pipeline A/B benchmark evidence harness (not a CI gate).
//!
//! Runs the ignored facade benchmark test in release mode and
//! surfaces its `METRIC` lines. Numbers are machine-local
//! evidence for the closure record only; `validate` never runs
//! this command.

use std::path::Path;
use std::process::Command;

/// Runs the HTTP A/B benchmark and reports success when the
/// harness completes and emits its metric lines.
pub(crate) fn bench_http(root: &Path) -> bool {
    let output = match Command::new("cargo")
        .args([
            "test",
            "-p",
            "orion-facade",
            "--release",
            "--test",
            "bench_http",
            "--",
            "--ignored",
            "--nocapture",
        ])
        .current_dir(root)
        .output()
    {
        Ok(output) => output,
        Err(err) => {
            println!("FAIL bench-http: cargo: {err}");
            return false;
        }
    };
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push('\n');
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    for line in text.lines() {
        if line.contains("METRIC") {
            println!("{line}");
        }
    }
    if !output.status.success() {
        println!("FAIL bench-http: benchmark test failed");
        println!("{text}");
        return false;
    }
    if !text.contains("METRIC baseline_ops_per_sec") || !text.contains("METRIC pipeline_ops_per_sec")
    {
        println!("FAIL bench-http: metric lines missing");
        return false;
    }
    let layers = Command::new("cargo")
        .args([
            "test",
            "-p",
            "orion-facade",
            "--release",
            "--test",
            "bench_layers",
            "--",
            "--ignored",
            "--nocapture",
        ])
        .current_dir(root)
        .output();
    match layers {
        Ok(out) if out.status.success() => {
            let ltext = String::from_utf8_lossy(&out.stdout);
            for line in ltext.lines() {
                if line.contains("METRIC") {
                    println!("{line}");
                }
            }
            ltext.contains("METRIC json_ops_per_sec")
                && ltext.contains("METRIC router_ops_per_sec")
                && ltext.contains("METRIC cache_ops_per_sec")
                && ltext.contains("METRIC wire_ops_per_sec")
        }
        _ => {
            println!("FAIL bench-http: layer benchmarks failed");
            false
        }
    }
}
