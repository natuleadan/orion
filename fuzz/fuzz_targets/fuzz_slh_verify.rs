//! Fuzz target for SLH-DSA signature verification of arbitrary inputs.

use std::io::{self, Read};

fn main() {
    let mut input = Vec::new();
    let _ = io::stdin().read_to_end(&mut input);
    if input.len() < 32 + 17088 {
        return;
    }
    let (public, rest) = input.split_at(32);
    let (signature, _) = rest.split_at(17088);
    let _ = orion_pq::slh_dsa::SlhDsaSha2_128f::verify_signature(
        public,
        &input[..1],
        signature,
    );
}
