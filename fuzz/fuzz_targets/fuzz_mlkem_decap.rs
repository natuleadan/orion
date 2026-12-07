//! Fuzz target for ML-KEM decapsulation of arbitrary ciphertexts.

use orion_pq::ml_kem::MlKem768;
use orion_pq::traits::PqKem;
use std::io::{self, Read};

fn main() {
    let mut input = Vec::new();
    let _ = io::stdin().read_to_end(&mut input);
    if input.len() < 2400 + 1088 {
        return;
    }
    let (secret, rest) = input.split_at(2400);
    let (ciphertext, _) = rest.split_at(1088);
    let mut out = [0_u8; 32];
    let _ = <MlKem768 as PqKem>::decapsulate(secret, ciphertext, &mut out);
}
