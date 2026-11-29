//! Fuzz target for POST-SSE extraction and SSE framing.

use std::io::{self, Read};

fn main() {
    let mut buf = Vec::new();
    let _ = io::stdin().read_to_end(&mut buf);
    orion_transport_rest::fuzz_parse_post_sse(&buf);
}
