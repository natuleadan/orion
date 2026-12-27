//! Fuzz target for the MCP JSON-RPC dispatcher.

use std::io::{self, Read};

fn main() {
    let mut buf = Vec::new();
    let _ = io::stdin().read_to_end(&mut buf);
    orion_adapters::fuzz_parse_mcp(&buf);
}
