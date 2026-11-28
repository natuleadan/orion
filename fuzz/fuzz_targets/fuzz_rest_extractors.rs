//! Fuzz target for `orion-transport-rest` extractors and asset key sanitizer.

use std::io::{self, Read};

fn main() {
    let mut buf = Vec::new();
    let _ = io::stdin().read_to_end(&mut buf);
    orion_transport_rest::fuzz_parse_rest(&buf);
}
