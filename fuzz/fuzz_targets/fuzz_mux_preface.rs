//! Fuzz target for `orion-mux` protocol multiplexer preface sniffer.

use std::io::{self, Read};

fn main() {
    let mut buf = Vec::new();
    let _ = io::stdin().read_to_end(&mut buf);
    orion_mux::fuzz_parse_mux(&buf);
}
