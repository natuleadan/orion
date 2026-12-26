//! Integration and binary smoke tests for `orion-cli`.

use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use orion_cli::{
    CommandFailure, InspectionSnapshot, ModuleNode, OutputFormat, RouteEntry, audit_routes, execute,
    parse_args, redact_secret_literals,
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
    assert!(openapi.contains("ProblemDetails"), "codec-rendered document carries the problem schema: {openapi}");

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
    assert!(ver_json.contains("\"package\":\"natuleadan-orion-cli\""));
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
    let controller = fs::read_to_string(tmp.join("invoices/controller.rs")).expect("controller");
    assert!(controller.contains("Invoices"));
    assert!(controller.contains("/invoices"));
    assert!(tmp.join("invoices/custom.rs").is_file(), "generation includes the preserved custom file");

    // Hand-edit the custom file, then regenerate through the binary:
    // generated files refresh, the custom file survives byte-for-byte.
    let custom_path = tmp.join("invoices/custom.rs");
    let hand_written = "// hand-written via cli test\npub const HAND_MADE: u32 = 7;\n";
    fs::write(&custom_path, hand_written).expect("hand edit");
    let regen_out = Command::new(bin)
        .args(["regen", "invoices", tmp.to_str().expect("utf8"), "--output", "json"])
        .output()
        .expect("regen");
    assert!(regen_out.status.success(), "regen succeeds: {}", String::from_utf8_lossy(&regen_out.stderr));
    let regen_stdout = String::from_utf8(regen_out.stdout).expect("utf8");
    assert!(regen_stdout.contains("\"custom_preserved\":true"), "regen reports preservation: {regen_stdout}");
    assert_eq!(fs::read_to_string(&custom_path).expect("custom"), hand_written);

    // Fresh regen into an empty tree creates custom.rs and reports so.
    let fresh_tmp = std::env::temp_dir().join(format!("orion-cli-regen-fresh-{stamp}"));
    let _ = fs::remove_dir_all(&fresh_tmp);
    let fresh_out = Command::new(bin)
        .args(["regen", "invoices", fresh_tmp.to_str().expect("utf8"), "--output", "json"])
        .output()
        .expect("fresh regen");
    assert!(fresh_out.status.success(), "fresh regen succeeds");
    let fresh_stdout = String::from_utf8(fresh_out.stdout).expect("utf8");
    assert!(fresh_stdout.contains("\"custom_preserved\":false"), "fresh regen reports created: {fresh_stdout}");
    assert!(fresh_tmp.join("invoices/custom.rs").is_file(), "fresh regen creates custom.rs");
    let _ = fs::remove_dir_all(&fresh_tmp);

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

#[test]
fn output_formats_are_stable_within_one_build() {
    let snap = sample_snapshot();
    let cases = [
        ("routes", "json"), ("routes", "table"), ("routes", "text"), ("routes", "dot"),
        ("openapi", "json"), ("openapi", "table"), ("openapi", "text"), ("openapi", "dot"),
        ("version", "json"), ("version", "text"),
        ("start", "json"), ("start", "text"),
        ("graph", "dot"), ("graph", "text"),
        ("doctor", "json"), ("doctor", "table"), ("doctor", "text"), ("doctor", "dot"),
    ];
    for (command, format) in cases {
        let (cmd, fmt) = parse_args(&[command, "--output", format]).expect("parse");
        let mut first = Vec::new();
        let mut second = Vec::new();
        let first_result = execute(&cmd, fmt, &snap, &mut first);
        let second_result = execute(&cmd, fmt, &snap, &mut second);
        assert_eq!(first_result.is_err(), second_result.is_err(), "{command}/{format}");
        assert_eq!(first, second, "{command}/{format} must be stable intra-build");
        assert!(!first.is_empty(), "{command}/{format} must emit output");
    }
}

#[test]
fn dot_output_is_distinct_from_json_and_uses_digraph() {
    let snap = sample_snapshot();
    for command in ["routes", "openapi"] {
        let (cmd, fmt) = parse_args(&[command, "--output", "dot"]).expect("parse dot");
        let mut dot = Vec::new();
        execute(&cmd, fmt, &snap, &mut dot).expect("exec dot");
        let (cmd, fmt) = parse_args(&[command, "--output", "json"]).expect("parse json");
        let mut json = Vec::new();
        execute(&cmd, fmt, &snap, &mut json).expect("exec json");
        assert_ne!(dot, json, "{command} dot must not alias json");
        let dot_text = String::from_utf8(dot).expect("utf8");
        assert!(dot_text.contains("digraph"), "{command} dot header");
        assert!(!dot_text.contains("secret123"));
    }
}

#[test]
fn routes_table_header_and_invalid_format_are_checked() {
    let snap = sample_snapshot();
    let (cmd, fmt) = parse_args(&["routes", "--output", "table"]).expect("parse table");
    let mut out = Vec::new();
    execute(&cmd, fmt, &snap, &mut out).expect("exec table");
    assert!(out.starts_with(b"METHOD\tPATH\tAUTH\n"), "table header must be stable");
    assert!(matches!(
        parse_args(&["routes", "--output", "yaml"]),
        Err(CommandFailure::InvalidFlag(_))
    ));
    assert!(OutputFormat::parse("yaml").is_err());
}

#[test]
fn doctor_output_and_debug_never_leak_secret_literals() {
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
    assert!(!format!("{findings:?}").contains("secret123"));
    assert!(format!("{findings:?}").contains("[REDACTED]"));
    assert_eq!(
        redact_secret_literals("/debug?token=secret123"),
        "/debug?token=[REDACTED]"
    );
    for format in ["json", "table", "text", "dot"] {
        let (cmd, fmt) = parse_args(&["doctor", "--output", format]).expect("parse doctor");
        let mut out = Vec::new();
        let _ = execute(&cmd, fmt, &bad, &mut out);
        let text = String::from_utf8(out).expect("utf8");
        assert!(!text.contains("secret123"), "{format} leaked the secret literal");
        assert!(text.contains("[REDACTED]"), "{format} must mark redaction");
    }
}

#[test]
fn cli_generates_app_artifacts_and_ready_resources() {
    fn temp_root(label: &str) -> std::path::PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let unique = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir()
            .join(format!("orion-cli-tmp-{}-{label}-{unique}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    let snap = sample_snapshot();
    let base = temp_root("run");

    let (cmd, fmt) = parse_args(&["gen", "app", "shop", base.to_str().expect("utf8 path")])
        .expect("parse gen app");
    let mut out = Vec::new();
    execute(&cmd, fmt, &snap, &mut out).expect("exec gen app");
    assert!(base.join("shop/src/main.rs").exists(), "app scaffold written");

    let (cmd, fmt) = parse_args(&["gen", "access-guard", "admin_only", base.to_str().expect("utf8 path")])
        .expect("parse gen guard");
    let mut out = Vec::new();
    execute(&cmd, fmt, &snap, &mut out).expect("exec gen guard");
    assert!(base.join("guard.rs").exists(), "access-guard artifact written");

    let (cmd, fmt) = parse_args(&["gen", "ready-resource", "email", base.to_str().expect("utf8 path")])
        .expect("parse gen ready-resource");
    let mut out = Vec::new();
    execute(&cmd, fmt, &snap, &mut out).expect("exec gen ready-resource");
    assert!(base.join("email/service.rs").exists(), "ready-resource tree written");

    let (cmd, fmt) = parse_args(&["gen", "resource", "orders", base.to_str().expect("utf8 path")])
        .expect("parse gen resource alias");
    let mut out = Vec::new();
    execute(&cmd, fmt, &snap, &mut out).expect("exec gen resource");
    assert!(base.join("orders/mod.rs").exists(), "resource alias still generates domains");

    let _ = std::fs::remove_dir_all(&base);
}
