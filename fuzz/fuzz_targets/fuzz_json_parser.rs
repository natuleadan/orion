//! Fuzz target for `orion-codec` JSON/NDJSON parser.

use std::io::{self, Read};

fn main() {
    let mut buf = Vec::new();
    let _ = io::stdin().read_to_end(&mut buf);
    orion_codec::json::fuzz_parse_json(&buf);
}
