//! Fuzz target for `orion-auth` JWT verifier.

use std::io::{self, Read};

fn main() {
    let mut buf = Vec::new();
    let _ = io::stdin().read_to_end(&mut buf);
    let _ = orion_auth::fuzz_parse_jwt(&buf);
}
