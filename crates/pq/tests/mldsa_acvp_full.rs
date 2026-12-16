//! Public NIST ACVP keyGen and sigGen vectors for ML-DSA 44/65/87.
//!
//! Only raw hex fields are versioned. Deterministic and hedged groups use
//! the FIPS 204 internal signature interface.

use orion_pq::{MlDsa44, MlDsa65, MlDsa87};

const KEYGEN: &str = include_str!("corpus/acvp/mldsa_keygen.txt");
const SIGGEN: &str = include_str!("corpus/acvp/mldsa_siggen.txt");

fn hex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "even hex length");
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().as_chunks::<2>().0 {
        out.push((digit(pair[0]) << 4) | digit(pair[1]));
    }
    out
}

fn seed32(text: &str) -> [u8; 32] {
    let bytes = hex(text);
    let Ok(out) = <[u8; 32]>::try_from(bytes) else {
        panic!("32-byte seed required");
    };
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

macro_rules! acvp {
    ($module:ident, $set:expr, $scheme:ty, $deterministic:path, $hedged:path) => {
        mod $module {
            use super::*;

            #[test]
            fn keygen_cases() {
                let mut cases = 0_usize;
                for line in KEYGEN.lines() {
                    let fields: Vec<&str> = line.split('|').collect();
                    if fields.first() != Some(&"KG") || fields.get(1) != Some(&$set) {
                        continue;
                    }
                    let mut secret = vec![0_u8; <$scheme>::SECRET_KEY_LEN];
                    let mut public = vec![0_u8; <$scheme>::PUBLIC_KEY_LEN];
                    <$scheme>::generate_from_seed(&seed32(fields[2]), &mut secret, &mut public)
                        .expect("keygen case");
                    assert_eq!(public, hex(fields[3]), "public key for {} case {cases}", $set);
                    assert_eq!(secret, hex(fields[4]), "secret key for {} case {cases}", $set);
                    cases += 1;
                }
                assert_eq!(cases, 25, "keyGen cases for {}", $set);
            }

            #[test]
            fn siggen_cases() {
                let mut cases = 0_usize;
                for line in SIGGEN.lines() {
                    let fields: Vec<&str> = line.split('|').collect();
                    if fields.first() != Some(&"SG") || fields.get(1) != Some(&$set) {
                        continue;
                    }
                    let secret = hex(fields[3]);
                    let message = hex(fields[4]);
                    let expected = hex(fields[6]);
                    let mut signature = vec![0_u8; <$scheme>::SIGNATURE_LEN];
                    if fields[2] == "1" {
                        $deterministic(&secret, &message, &mut signature)
                            .expect("deterministic case");
                    } else {
                        $hedged(&secret, &message, &seed32(fields[5]), &mut signature)
                            .expect("hedged case");
                    }
                    assert_eq!(signature, expected, "signature for {} case {cases}", $set);
                    cases += 1;
                }
                assert_eq!(cases, 20, "sigGen cases for {}", $set);
            }
        }
    };
}

acvp!(
    dsa44,
    "ML-DSA-44",
    MlDsa44,
    MlDsa44::sign_internal_kat,
    MlDsa44::sign_hedged
);
acvp!(
    dsa65,
    "ML-DSA-65",
    MlDsa65,
    MlDsa65::sign_deterministic,
    MlDsa65::sign_hedged
);
acvp!(
    dsa87,
    "ML-DSA-87",
    MlDsa87,
    MlDsa87::sign_internal_kat,
    MlDsa87::sign_hedged
);
