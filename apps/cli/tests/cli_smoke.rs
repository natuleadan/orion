//! Smoke tests for `orion-cli` commands and output formats.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use orion_cli::{
    InspectionSnapshot, ModuleNode, OutputFormat, RouteEntry, execute, parse_args,
};

fn sample_snapshot() -> InspectionSnapshot {
    InspectionSnapshot {
        routes: vec![
            RouteEntry {
                method: "GET".to_owned(),
                path: "/health".to_owned(),
                auth_posture: Some("AllowAnonymous".to_owned()),
            },
            RouteEntry {
                method: "POST".to_owned(),
                path: "/orders".to_owned(),
                auth_posture: None,
            },
        ],
        modules: vec![ModuleNode {
            name: "orders".to_owned(),
            deps: vec!["contracts".to_owned()],
        }],
    }
}

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!("orion_cli_{label}_{nanos}"))
}

#[test]
fn cli_supports_all_inspection_commands_and_output_formats() {
    let snapshot = sample_snapshot();

    for (args, expected) in [
        (&["version", "--output", "json"][..], "\"version\":"),
        (&["routes", "--output", "table"][..], "METHOD\tPATH\tAUTH"),
        (&["openapi"][..], "\"openapi\":\"3.1.0\""),
        (&["proto"][..], "service OrionService"),
        (&["graph", "--output=dot"][..], "digraph orion"),
        (&["doctor"][..], "POST /orders"),
        (&["start", "127.0.0.1:9000"][..], "127.0.0.1:9000"),
    ] {
        let (cmd, fmt) = parse_args(args).expect("parse args");
        let mut buf = Vec::new();
        execute(&cmd, fmt, &snapshot, &mut buf).expect("execute");
        let out = String::from_utf8(buf).expect("utf8");
        assert!(out.contains(expected), "missing '{expected}' in '{out}'");
    }

    assert_eq!(OutputFormat::parse("text").expect("text"), OutputFormat::Text);
    assert!(OutputFormat::parse("xml").is_err());
}

#[test]
fn cli_gen_creates_six_files_in_target_dir() {
    let root = temp_dir("gen");
    let root_str = root.to_str().expect("utf8 path");
    let (cmd, fmt) = parse_args(&["gen", "telemetry", root_str]).expect("parse gen");
    let mut buf = Vec::new();
    execute(&cmd, fmt, &InspectionSnapshot::default(), &mut buf).expect("run gen");
    let out = String::from_utf8(buf).expect("utf8");
    assert!(out.contains("generated 6 files"));
    assert!(root.join("telemetry/module.rs").exists());
    let _ = fs::remove_dir_all(&root);
}
