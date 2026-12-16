//! Public NIST ACVP `sigVer` vectors for ML-DSA 44/65/87.
//!
//! Only raw hex fields are versioned; these vectors use the internal
//! FIPS 204 signature interface (over `mu`), not the external one.

use orion_pq::{MlDsa44, MlDsa65, MlDsa87};

const CORPUS: &str = include_str!("corpus/acvp/mldsa_sigver.txt");

fn hex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "even hex length");
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    for pair in bytes.as_chunks::<2>().0 {
        out.push((digit(pair[0]) << 4) | digit(pair[1]));
    }
    out
}

fn digit(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => panic!("invalid hex digit"),
    }
}

macro_rules! sigver {
    ($set:expr, $verify:path) => {
        #[test]
        fn verify_cases() {
            let mut cases = 0_usize;
            for line in CORPUS.lines() {
                let fields: Vec<&str> = line.split('|').collect();
                if fields.first() != Some(&"SV") || fields.get(1) != Some(&$set) {
                    continue;
                }
                let public = hex(fields[2]);
                let message = hex(fields[3]);
                let signature = hex(fields[4]);
                let accepted = $verify(&public, &message, &signature).is_ok();
                assert_eq!(accepted, fields[5] == "1", "verdict mismatch for {} case {cases}", $set);
                cases += 1;
            }
            assert_eq!(cases, 15, "sigVer cases for {}", $set);
        }
    };
}

mod dsa44 {
    use super::*;
    sigver!("ML-DSA-44", MlDsa44::verify_internal_kat);
}

mod dsa65 {
    use super::*;
    sigver!("ML-DSA-65", MlDsa65::verify_signature);
}

mod dsa87 {
    use super::*;
    sigver!("ML-DSA-87", MlDsa87::verify_internal_kat);
}
