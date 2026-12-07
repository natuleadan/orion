//! Fuzz target for X-Wing decapsulation of arbitrary ciphertexts.

use orion_pq::traits::PqKem;
use orion_pq::xwing::MlKem768XWing;
use std::io::{self, Read};

fn main() {
    let mut input = Vec::new();
    let _ = io::stdin().read_to_end(&mut input);
    if input.len() < 32 + 1120 {
        return;
    }
    let (secret, rest) = input.split_at(32);
    let _ = <MlKem768XWing as PqKem>::decapsulate(secret, &rest[..1120], &mut [0_u8; 32]);
}
