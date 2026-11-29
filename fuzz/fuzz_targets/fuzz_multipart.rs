//! Fuzz target for the bounded multipart/form-data extractor.

use std::io::{self, Read};

fn main() {
    let mut buf = Vec::new();
    let _ = io::stdin().read_to_end(&mut buf);
    orion_transport_rest::fuzz_parse_multipart(&buf);
}
