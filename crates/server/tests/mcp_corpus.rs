//! Frozen corpus replay for the MCP JSON-RPC parser (Gate 4).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use orion_adapters::{McpAdapter, McpOriginGuard, fuzz_parse_mcp};

#[test]
fn replay_frozen_mcp_corpus() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../adapters/tests/corpus/mcp");
    let mut count = 0_usize;
    for entry in fs::read_dir(&dir).expect("corpus/mcp").flatten() {
        if entry.path().is_file() {
            let bytes = fs::read(entry.path()).expect("seed");
            fuzz_parse_mcp(&bytes);
            count += 1;
        }
    }
    assert!(count >= 4, "corpus/mcp must have at least 4 seeds");

    let init = fs::read(dir.join("seed_01_initialize.txt")).expect("initialize seed");
    let adapter = McpAdapter::new(McpOriginGuard::new(["https://app.example.com"]));
    let headers = BTreeMap::from([(
        String::from("origin"),
        String::from("https://app.example.com"),
    )]);
    let result = adapter.handle(&init, &headers).expect("valid initialize");
    let body = String::from_utf8(result.body).expect("utf-8");
    assert!(body.contains("protocolVersion"), "{body}");
}
