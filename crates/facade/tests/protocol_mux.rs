//! `ProtocolMux`, H2 Rapid Reset, MCP origin guard, and corpus replay tests for `orion-facade`.

use std::fs;
use std::path::Path;

use orion_contracts::ErrorKind;
use orion_facade::{
    DetectedProtocol, McpOriginGuard, RapidResetGuard, ToolAccess, ToolCallKind, ToolPolicy,
    fuzz_parse_mux, sniff_preface,
};

#[test]
fn mux_preface_sniffing_rapid_reset_and_mcp_origin_guard() {
    assert_eq!(sniff_preface(b"\x16\x03\x01\x00\x05"), DetectedProtocol::Tls);
    assert_eq!(
        sniff_preface(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"),
        DetectedProtocol::Http2Cleartext
    );
    assert_eq!(sniff_preface(b"GET /health HTTP/1.1\r\n"), DetectedProtocol::Http1);
    assert_eq!(sniff_preface(b"PRI *"), DetectedProtocol::Unknown);

    let mut rr = RapidResetGuard::new(2, 1_000);
    rr.record_reset(10).expect("1");
    rr.record_reset(20).expect("2");
    assert_eq!(
        rr.record_reset(30).unwrap_err().kind(),
        ErrorKind::RateLimited
    );

    let mcp = McpOriginGuard::new(["https://app.example.com"]);
    mcp.validate_origin(Some("https://app.example.com"))
        .expect("allowed origin");
    assert_eq!(
        mcp.validate_origin(None).unwrap_err().kind(),
        ErrorKind::Forbidden
    );
    assert_eq!(
        mcp.validate_origin(Some("https://evil.test")).unwrap_err().kind(),
        ErrorKind::Forbidden
    );
}

#[test]
fn mcp_tool_policy_gates_role_read_only_and_payload() {
    let policy = ToolPolicy::new(Some("admin"), ToolAccess::ReadOnly, 64);
    policy
        .check(Some("admin"), ToolCallKind::Read, 64)
        .expect("allowed");
    assert_eq!(
        policy
            .check(Some("viewer"), ToolCallKind::Read, 1)
            .unwrap_err()
            .kind(),
        ErrorKind::Forbidden
    );
    assert_eq!(
        policy
            .check(Some("admin"), ToolCallKind::Write, 1)
            .unwrap_err()
            .kind(),
        ErrorKind::Forbidden
    );
    assert_eq!(
        policy
            .check(Some("admin"), ToolCallKind::Read, 65)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    ToolPolicy::new(None::<String>, ToolAccess::ReadWrite, 0)
        .check(None, ToolCallKind::Read, 0)
        .expect("open policy");
}

#[test]
fn replay_frozen_mux_preface_corpus_with_assertions() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/mux");
    let mut count = 0_usize;
    for entry in fs::read_dir(&dir).expect("corpus/mux").flatten() {
        if entry.path().is_file() {
            let bytes = fs::read(entry.path()).expect("seed");
            fuzz_parse_mux(&bytes);
            count += 1;
        }
    }
    assert!(count >= 4, "corpus/mux must have at least 4 seeds");
    let h2 = fs::read(dir.join("seed_01_h2.bin")).expect("h2");
    assert_eq!(sniff_preface(&h2), DetectedProtocol::Http2Cleartext);
    let tls = fs::read(dir.join("seed_02_tls.bin")).expect("tls");
    assert_eq!(sniff_preface(&tls), DetectedProtocol::Tls);
}

#[test]
fn adapter_boot_and_shutdown_order_follow_dag() {
    use orion_facade::{adapter_boot_order, adapter_shutdown_order};

    let defs: &[(&str, &[&str])] = &[
        ("rest", &[]),
        ("wss", &["rest"]),
        ("grpc", &["rest"]),
        ("mux", &["wss", "grpc"]),
    ];
    let boot = adapter_boot_order(defs).expect("dag");
    assert_eq!(boot.first(), Some(&"rest"));
    assert_eq!(boot.last(), Some(&"mux"));
    let drain = adapter_shutdown_order(defs).expect("reverse");
    assert_eq!(drain.first(), Some(&"mux"));
    assert_eq!(drain.last(), Some(&"rest"));
    assert!(adapter_boot_order(&[("a", &["b"]), ("b", &["a"])]).is_err());
}
