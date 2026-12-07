//! Fuzz target for the hybrid handshake hello decoder.

use std::io::{self, Read};

fn main() {
    let mut input = Vec::new();
    let _ = io::stdin().read_to_end(&mut input);
    orion_wire::hybrid::fuzz_parse_hello(&input);
}
