//! Fuzz target for `orion-facade` protocol multiplexer preface sniffer.

use std::io::{self, Read};

fn main() {
    let mut buf = Vec::new();
    let _ = io::stdin().read_to_end(&mut buf);
    orion_facade::fuzz_parse_mux(&buf);
}
