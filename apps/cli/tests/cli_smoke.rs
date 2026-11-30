//! Integration and binary smoke tests for `orion-cli`.

use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use orion_cli::{
    CommandFailure, InspectionSnapshot, ModuleNode, OutputFormat, RouteEntry, audit_routes, execute,
    parse_args,
};

fn sample_snapshot() -> InspectionSnapshot {
    InspectionSnapshot {
        routes: vec![
            RouteEntry {
                method: "GET".to_owned(),
                path: "/orders".to_owned(),
                auth_posture: Some("Auth".to_owned()),
            },
            RouteEntry {
                method: "POST".to_owned(),
                path: "/orders".to_owned(),
                auth_posture: Some("Auth".to_owned()),
            },
            RouteEntry {
                method: "GET".to_owned(),
                path: "/health".to_owned(),
                auth_posture: Some("AllowAnonymous".to_owned()),
            },
        ],
        modules: vec![
            ModuleNode {
                name: "orders".to_owned(),
                deps: vec!["contracts".to_owned(), "codec".to_owned()],
            },
            ModuleNode {
                name: "isolated".to_owned(),
                deps: vec![],
            },
        ],
    }
}

#[test]
fn cli_renders_valid_proto_openapi_graph_and_escapes_json() {
    let snap = sample_snapshot();

    let (cmd, fmt) = parse_args(&["proto"]).expect("parse proto");
    let mut out = Vec::new();
    execute(&cmd, fmt, &snap, &mut out).expect("exec proto");
    let proto = String::from_utf8(out).expect("utf8");
    assert!(proto.contains("message OrionRequest {"));
    assert!(proto.contains("message OrionResponse {"));
    assert!(proto.contains("rpc Call0 (OrionRequest) returns (OrionResponse);"));

    let (cmd, fmt) = parse_args(&["proto", "--output", "json"]).expect("parse proto json");
    let mut out = Vec::new();
    execute(&cmd, fmt, &snap, &mut out).expect("exec proto json");
    let proto_json = String::from_utf8(out).expect("utf8");
    assert!(proto_json.starts_with("{\"syntax\":\"proto3\",\"proto\":\""));

    let (cmd, fmt) = parse_args(&["openapi", "--output=json"]).expect("parse openapi");
    let mut out = Vec::new();
    execute(&cmd, fmt, &snap, &mut out).expect("exec openapi");
    let openapi = String::from_utf8(out).expect("utf8");
    assert_eq!(openapi.matches("\"/orders\":{").count(), 1, "merged path keys");
    assert!(openapi.contains("\"get\":") && openapi.contains("\"post\":"));

    let (cmd, fmt) = parse_args(&["graph", "--output", "json"]).expect("parse graph json");
    let mut out = Vec::new();
    execute(&cmd, fmt, &snap, &mut out).expect("exec graph json");
    let graph_json = String::from_utf8(out).expect("utf8");
    assert!(graph_json.contains("\"deps\":[\"contracts\",\"codec\"]"));
    assert!(graph_json.contains("\"modules\":["));
    assert!(graph_json.contains("\"orion_http_errors_total\":"));

    let (cmd, fmt) = parse_args(&["graph", "--output=dot"]).expect("parse graph dot");
    let mut out = Vec::new();
    execute(&cmd, fmt, &snap, &mut out).expect("exec graph dot");
    let dot = String::from_utf8(out).expect("utf8");
    assert!(dot.contains("\"orders\" -> \"contracts\";"));
    assert!(dot.contains("\"isolated\";"));

    let (cmd, fmt) = parse_args(&["start", "127.0.0.1:8080\"bad\n", "--output=json"]).expect("start");
    let mut out = Vec::new();
    execute(&cmd, fmt, &snap, &mut out).expect("exec start");
    let start_json = String::from_utf8(out).expect("utf8");
    assert!(start_json.contains("\\\"bad\\n"));

    let (cmd, fmt) = parse_args(&["version", "--output=json"]).expect("version");
    let mut out = Vec::new();
    execute(&cmd, fmt, &snap, &mut out).expect("exec version");
    let ver_json = String::from_utf8(out).expect("utf8");
    assert!(ver_json.contains("\"package\":\"orion-cli\""));
    assert!(ver_json.contains("\"rustc\":\""));
    assert!(!ver_json.contains("\"rustc\":\"unknown\""));
    assert!(ver_json.contains("\"features\":\"cli,default\""));
    assert!(ver_json.contains("\"git_sha\":\""));
    assert!(!ver_json.contains("\"git_sha\":\"unknown\""));
}

#[test]
fn doctor_flags_missing_auth_and_secrets_with_error_exit() {
    let bad = InspectionSnapshot {
        routes: vec![RouteEntry {
            method: "GET".to_owned(),
            path: "/debug?token=secret123".to_owned(),
            auth_posture: None,
        }],
        modules: vec![],
    };
    let findings = audit_routes(&bad.routes);
    assert_eq!(findings.len(), 2);

    let (cmd, fmt) = parse_args(&["doctor", "--output", "json"]).expect("parse doctor");
    let mut out = Vec::new();
    let err = execute(&cmd, fmt, &bad, &mut out).unwrap_err();
    assert!(matches!(err, CommandFailure::DoctorFindings(2)));
}

#[test]
fn compiled_binary_reports_non_empty_workspace_snapshot_and_generates_module() {
    let bin = env!("CARGO_BIN_EXE_orion");
    let routes_out = Command::new(bin).args(["routes", "--output", "json"]).output().expect("run");
    assert!(routes_out.status.success());
    let stdout = String::from_utf8(routes_out.stdout).expect("utf8");
    assert!(stdout.contains("/_live") && stdout.contains("/v1/operations"));

    let doctor_out = Command::new(bin).args(["doctor"]).output().expect("doctor");
    assert!(doctor_out.status.success());

    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_nanos();
    let tmp = std::env::temp_dir().join(format!("orion-cli-gen-{stamp}"));
    let _ = fs::remove_dir_all(&tmp);
    let gen_out = Command::new(bin)
        .args(["gen", "invoices", tmp.to_str().expect("utf8"), "--output", "json"])
        .output()
        .expect("gen");
    assert!(gen_out.status.success());
    assert!(tmp.join("invoices/mod.rs").is_file());
    let _ = fs::remove_dir_all(&tmp);
    assert_eq!(OutputFormat::parse("json").expect("fmt"), OutputFormat::Json);
}

#[test]
fn metrics_command_exposes_http_error_counter() {
    use orion_contracts::http_errors_total;

    let (cmd, fmt) = parse_args(&["metrics", "--output=json"]).expect("parse metrics");
    let snap = sample_snapshot();
    let mut out = Vec::new();
    execute(&cmd, fmt, &snap, &mut out).expect("exec metrics");
    let text = String::from_utf8(out).expect("utf8");
    assert_eq!(
        text.trim(),
        format!("{{\"orion_http_errors_total\":{}}}", http_errors_total())
    );
}
