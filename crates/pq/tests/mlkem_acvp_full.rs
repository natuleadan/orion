//! Full public NIST ACVP coverage for ML-KEM keyGen and encapDecap.
//!
//! Only raw hex fields are versioned in `tests/corpus/acvp/`; the JSON
//! sources are public ACVP data and stay outside the repository.

use orion_pq::error::PqError;
use orion_pq::kem::MlKemParams;
use orion_pq::ml_kem::{
    Ciphertext, DecapsulationKey, EncapsulationKey, MlKem1024, MlKem512, MlKem768, SharedSecret,
};
use orion_pq::traits::EntropySource;

const KEYGEN: &str = include_str!("corpus/acvp/mlkem_keygen.txt");
const ENCAP: &str = include_str!("corpus/acvp/mlkem_encap.txt");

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

struct FixedEntropy([u8; 32]);

impl EntropySource for FixedEntropy {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), PqError> {
        if out.len() > self.0.len() {
            return Err(PqError::RandomnessExhausted);
        }
        out.copy_from_slice(&self.0[..out.len()]);
        Ok(())
    }
}

macro_rules! level_checks {
    ($tag:expr, $mech:ty) => {
        #[test]
        fn keygen_all_cases() {
            let mut cases = 0_usize;
            for line in KEYGEN.lines().filter(|line| line.starts_with(concat!("KG|", $tag, "|"))) {
                let fields: Vec<&str> = line.split('|').collect();
                let mut seed = [0_u8; 64];
                seed[..32].copy_from_slice(&hex(fields[2]));
                seed[32..].copy_from_slice(&hex(fields[3]));
                let mut ek = [0_u8; <$mech as MlKemParams>::ENCAPSULATION_KEY_LEN];
                let mut dk = [0_u8; <$mech as MlKemParams>::DECAPSULATION_KEY_LEN];
                <$mech>::generate_from_seed(&seed, &mut ek, &mut dk).expect("keygen");
                assert_eq!(ek.as_slice(), hex(fields[4]).as_slice(), "ek mismatch");
                assert_eq!(dk.as_slice(), hex(fields[5]).as_slice(), "dk mismatch");
                cases += 1;
            }
            assert!(cases > 0, "keyGen cases for {}", $tag);
        }

        #[test]
        fn encaps_and_decaps_all_cases() {
            let mut encaps = 0_usize;
            let mut decaps = 0_usize;
            for line in ENCAP.lines() {
                let fields: Vec<&str> = line.split('|').collect();
                if fields.first() != Some(&"EN") || fields.get(1) != Some(&$tag) {
                    continue;
                }
                let mut message = [0_u8; 32];
                message.copy_from_slice(&hex(fields[3]));
                let mut ciphertext = [0_u8; <$mech as MlKemParams>::CIPHERTEXT_LEN];
                let mut secret = [0_u8; 32];
                <$mech>::encapsulate_deterministic(
                    &hex(fields[2]),
                    &message,
                    &mut ciphertext,
                    &mut secret,
                )
                .expect("encapsulation");
                assert_eq!(ciphertext.as_slice(), hex(fields[4]).as_slice(), "ct mismatch");
                assert_eq!(secret.as_slice(), hex(fields[5]).as_slice(), "ss mismatch");
                encaps += 1;
            }
            for line in ENCAP.lines() {
                let fields: Vec<&str> = line.split('|').collect();
                if fields.first() != Some(&"DE") || fields.get(1) != Some(&$tag) {
                    continue;
                }
                let secret = <$mech>::decapsulate_ciphertext(&hex(fields[2]), &hex(fields[3]))
                    .expect("decapsulation");
                assert_eq!(secret.as_slice(), hex(fields[4]).as_slice(), "decaps mismatch");
                decaps += 1;
            }
            assert!(encaps > 0 && decaps > 0, "encap/decap cases for {}", $tag);
        }
    };
}

mod k512 {
    use super::*;
    level_checks!("512", MlKem512);
}

mod k1024 {
    use super::*;
    level_checks!("1024", MlKem1024);
}

#[test]
fn keygen_768_all_cases() {
    let mut cases = 0_usize;
    for line in KEYGEN.lines().filter(|line| line.starts_with("KG|768|")) {
        let fields: Vec<&str> = line.split('|').collect();
        let mut seed = [0_u8; 64];
        seed[..32].copy_from_slice(&hex(fields[2]));
        seed[32..].copy_from_slice(&hex(fields[3]));
        let pair = MlKem768::generate_from_seed(&seed);
        assert_eq!(pair.encapsulation.as_slice().as_slice(), hex(fields[4]).as_slice(), "ek");
        assert_eq!(pair.decapsulation.as_slice().as_slice(), hex(fields[5]).as_slice(), "dk");
        cases += 1;
    }
    assert!(cases > 0, "768 keyGen cases");
}

#[test]
fn encaps_and_decaps_768_all_cases() {
    let mut encaps = 0_usize;
    let mut decaps = 0_usize;
    for line in ENCAP.lines() {
        let fields: Vec<&str> = line.split('|').collect();
        if fields.first() != Some(&"EN") || fields.get(1) != Some(&"768") {
            continue;
        }
        let ek = EncapsulationKey::from_slice(&hex(fields[2])).expect("ek");
        let (ciphertext, secret) =
            MlKem768::encapsulate_secret(&ek, &mut FixedEntropy({
                let mut m = [0_u8; 32];
                m.copy_from_slice(&hex(fields[3]));
                m
            }))
            .expect("encapsulation");
        assert_eq!(ciphertext.as_slice().as_slice(), hex(fields[4]).as_slice(), "ct");
        secret.with_exposed(|bytes| {
            assert_eq!(bytes.as_slice(), hex(fields[5]).as_slice(), "ss");
        });
        encaps += 1;
    }
    for line in ENCAP.lines() {
        let fields: Vec<&str> = line.split('|').collect();
        if fields.first() != Some(&"DE") || fields.get(1) != Some(&"768") {
            continue;
        }
        let dk = DecapsulationKey::try_from_slice(&hex(fields[2])).expect("dk");
        let ciphertext = Ciphertext::from_slice(&hex(fields[3])).expect("ct");
        let secret: SharedSecret = MlKem768::decapsulate_ciphertext(&dk, &ciphertext);
        secret.with_exposed(|bytes| {
            assert_eq!(bytes.as_slice(), hex(fields[4]).as_slice(), "decaps ss");
        });
        decaps += 1;
    }
    assert!(encaps > 0 && decaps > 0, "768 encap/decap cases");
}
