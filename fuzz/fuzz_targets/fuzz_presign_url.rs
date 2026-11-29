//! Fuzz target for presigned asset URL generation and verification.

use std::io::{self, Read};

fn main() {
    let mut buf = Vec::new();
    let _ = io::stdin().read_to_end(&mut buf);
    orion_transport_rest::fuzz_parse_presign(&buf);
}
