//! Fuzz target for `orion-crypto` AEAD envelope parser.

use std::io::{self, Read};

fn main() {
    let mut buf = Vec::new();
    let _ = io::stdin().read_to_end(&mut buf);
    orion_crypto::fuzz_parse(&buf);
}
