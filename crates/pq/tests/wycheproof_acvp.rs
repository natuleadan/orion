//! Public Wycheproof vectors for ML-DSA verification and ML-KEM decapsulation.
//!
//! Only raw hex fields are versioned, with no external code or prose.

use orion_pq::kem::MlKemParams;
use orion_pq::ml_kem::{MlKem1024, MlKem512};
use orion_pq::{MlDsa44, MlDsa65, MlDsa87};

fn verify44(
    public: &[u8],
    context: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), orion_pq::PqError> {
    MlDsa44::verify_with_context(public, context, message, signature)
}

fn verify65(
    public: &[u8],
    context: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), orion_pq::PqError> {
    MlDsa65::verify_with_context(public, context, message, signature)
}

fn verify87(
    public: &[u8],
    context: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), orion_pq::PqError> {
    MlDsa87::verify_with_context(public, context, message, signature)
}

fn hex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "even hex length");
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().as_chunks::<2>().0 {
        out.push((digit(pair[0]) << 4) | digit(pair[1]));
    }
    out
}

fn hex_array<const N: usize>(text: &str) -> [u8; N] {
    let bytes = hex(text);
    let Ok(out) = <[u8; N]>::try_from(bytes) else {
        panic!("unexpected field length");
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

macro_rules! dsa_verify {
    ($module:ident, $set:expr, $verify:path, $file:expr) => {
        mod $module {
            use super::*;

            #[test]
            fn verify_cases() {
                let mut cases = 0_usize;
                for line in include_str!($file).lines() {
                    let fields: Vec<&str> = line.split('|').collect();
                    if fields.first() != Some(&"WV") || fields.get(1) != Some(&$set) {
                        continue;
                    }
                    let accepted = $verify(
                        &hex(fields[2]),
                        &hex(fields[3]),
                        &hex(fields[4]),
                        &hex(fields[5]),
                    )
                    .is_ok();
                    assert_eq!(accepted, fields[6] == "1", "verdict at case {cases}");
                    cases += 1;
                }
                assert!(cases > 0, "Wycheproof cases for {}", $set);
            }
        }
    };
}

dsa_verify!(
    dsa44,
    "ML-DSA-44",
    verify44,
    "corpus/acvp/wycheproof_mldsa44.txt"
);
dsa_verify!(
    dsa65,
    "ML-DSA-65",
    verify65,
    "corpus/acvp/wycheproof_mldsa65.txt"
);
dsa_verify!(
    dsa87,
    "ML-DSA-87",
    verify87,
    "corpus/acvp/wycheproof_mldsa87.txt"
);

macro_rules! kem_decaps {
    ($module:ident, $set:expr, $scheme:ty, $file:expr) => {
        mod $module {
            use super::*;

            #[test]
            fn decaps_cases() {
                let mut cases = 0_usize;
                for line in include_str!($file).lines() {
                    let fields: Vec<&str> = line.split('|').collect();
                    if fields.first() != Some(&"WV") || fields.get(1) != Some(&$set) {
                        continue;
                    }
                    if fields[3].len() != 2 * <$scheme as MlKemParams>::ENCAPSULATION_KEY_LEN
                        || fields[4].len() != 2 * <$scheme as MlKemParams>::CIPHERTEXT_LEN
                        || fields[5].len() != 64
                    {
                        continue;
                    }
                    let seed = hex_array::<64>(fields[2]);
                    let mut ek = [0_u8; <$scheme as MlKemParams>::ENCAPSULATION_KEY_LEN];
                    let mut dk = [0_u8; <$scheme as MlKemParams>::DECAPSULATION_KEY_LEN];
                    <$scheme>::generate_from_seed(&seed, &mut ek, &mut dk).expect("seed keygen");
                    let expected_ek = hex_array::<
                        { <$scheme as MlKemParams>::ENCAPSULATION_KEY_LEN },
                    >(fields[3]);
                    assert_eq!(ek, expected_ek, "encapsulation key at case {cases}");

                    let ciphertext = hex(fields[4]);
                    let expected = hex_array::<32>(fields[5]);
                    let actual = <$scheme>::decapsulate_ciphertext(&dk, &ciphertext).expect("decaps");
                    assert_eq!(
                        actual == expected,
                        fields[6] == "1",
                        "decaps verdict at case {cases}"
                    );
                    cases += 1;
                }
                assert!(cases > 0, "Wycheproof cases for {}", $set);
            }
        }
    };
}

kem_decaps!(
    kem512,
    "ML-KEM-512",
    MlKem512,
    "corpus/acvp/wycheproof_mlkem512.txt"
);
#[test]
fn kem768_decaps_cases() {
    use orion_pq::ml_kem::{Ciphertext, MlKem768};

    let mut cases = 0_usize;
    for line in include_str!("corpus/acvp/wycheproof_mlkem768.txt").lines() {
        let fields: Vec<&str> = line.split('|').collect();
        if fields.first() != Some(&"WV") || fields.get(1) != Some(&"ML-KEM-768") {
            continue;
        }
        if fields[3].len() != 2 * 1184 || fields[4].len() != 2 * 1088 || fields[5].len() != 64 {
            continue;
        }
        let seed = hex_array::<64>(fields[2]);
        let pair = MlKem768::generate_from_seed(&seed);
        assert_eq!(&pair.encapsulation.as_slice()[..], hex(fields[3]).as_slice(), "ek");

        let ciphertext = Ciphertext::from_slice(&hex(fields[4])).expect("ciphertext");
        let actual = MlKem768::decapsulate_ciphertext(&pair.decapsulation, &ciphertext);
        let expected = hex_array::<32>(fields[5]);
        actual.with_exposed(|bytes| {
            assert_eq!(*bytes == expected, fields[6] == "1", "decaps verdict at case {cases}");
        });
        cases += 1;
    }
    assert!(cases > 0, "Wycheproof cases for ML-KEM-768");
}

kem_decaps!(
    kem1024,
    "ML-KEM-1024",
    MlKem1024,
    "corpus/acvp/wycheproof_mlkem1024.txt"
);
