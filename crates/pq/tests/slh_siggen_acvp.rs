//! Public NIST ACVP `sigGen` vectors for SLH-DSA, with messages up to 8192 bytes.
//!
//! Only raw hex fields are versioned. Hedged groups use `additionalRandomness`
//! as the `opt_rand` input of `PRF_msg`.

use orion_pq::fake::CounterEntropy;
use orion_pq::slh_dsa::{
    SlhDsaSha2_128f, SlhDsaSha2_128s, SlhDsaSha2_192f, SlhDsaSha2_192s, SlhDsaSha2_256f,
    SlhDsaSha2_256s, SlhDsaShake128f, SlhDsaShake128s, SlhDsaShake192f, SlhDsaShake192s,
    SlhDsaShake256f, SlhDsaShake256s,
};
use orion_pq::traits::PqSignature;

const CORPUS: &str = include_str!("corpus/acvp/slh_siggen.txt");

fn hex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "even hex length");
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().as_chunks::<2>().0 {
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

macro_rules! siggen {
    ($module:ident, $set:expr, $scheme:ty, $expected:expr) => {
        mod $module {
            use super::*;

            #[test]
            #[ignore = "slow: full ACVP sigGen corpus"]
            fn sign_cases() {
                let mut cases = 0_usize;
                let mut hedged = 0_usize;
                for line in CORPUS.lines() {
                    let fields: Vec<&str> = line.split('|').collect();
                    if fields.first() != Some(&"SG") || fields.get(1) != Some(&$set) {
                        continue;
                    }
                    let secret = hex(fields[3]);
                    let opt_rand = hex(fields[4]);
                    let message = hex(fields[5]);
                    if cfg!(debug_assertions) && message.len() > 2048 {
                        continue;
                    }
                    let expected = hex(fields[6]);
                    let mut signature = vec![0_u8; <$scheme>::SIGNATURE_LEN];
                    if opt_rand.is_empty() {
                        <$scheme>::sign_deterministic(&secret, &message, &mut signature)
                            .expect("deterministic case");
                    } else {
                        <$scheme>::sign_hedged(&secret, &message, &opt_rand, &mut signature)
                            .expect("hedged case");
                        hedged += 1;
                    }
                    assert_eq!(signature, expected, "signature for {} case {cases}", $set);
                    cases += 1;
                }
                if cfg!(debug_assertions) {
                    assert!(cases > 0, "debug subset for {}", $set);
                } else {
                    assert_eq!(cases, $expected, "sigGen cases for {}", $set);
                }
                assert!(hedged > 0, "hedged vectors exercised for {}", $set);
            }
        }
    };
}

siggen!(sha2_128f, "SLH-DSA-SHA2-128f", SlhDsaSha2_128f, 14);
siggen!(sha2_128s, "SLH-DSA-SHA2-128s", SlhDsaSha2_128s, 14);
siggen!(sha2_192f, "SLH-DSA-SHA2-192f", SlhDsaSha2_192f, 14);
siggen!(sha2_192s, "SLH-DSA-SHA2-192s", SlhDsaSha2_192s, 14);
siggen!(sha2_256f, "SLH-DSA-SHA2-256f", SlhDsaSha2_256f, 20);
siggen!(sha2_256s, "SLH-DSA-SHA2-256s", SlhDsaSha2_256s, 14);
siggen!(shake_128f, "SLH-DSA-SHAKE-128f", SlhDsaShake128f, 20);
siggen!(shake_128s, "SLH-DSA-SHAKE-128s", SlhDsaShake128s, 14);
siggen!(shake_192f, "SLH-DSA-SHAKE-192f", SlhDsaShake192f, 14);
siggen!(shake_192s, "SLH-DSA-SHAKE-192s", SlhDsaShake192s, 14);
siggen!(shake_256f, "SLH-DSA-SHAKE-256f", SlhDsaShake256f, 20);
siggen!(shake_256s, "SLH-DSA-SHAKE-256s", SlhDsaShake256s, 14);

#[test]
#[ignore = "slow: maximum-size message on a bounded stack"]
fn maximum_message_signs_on_a_bounded_stack() {
    let handle = std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(|| {
            let mut entropy = CounterEntropy::new(97);
            let mut secret = [0_u8; SlhDsaSha2_192s::SECRET_KEY_LEN];
            let mut public = [0_u8; SlhDsaSha2_192s::PUBLIC_KEY_LEN];
            SlhDsaSha2_192s::generate(&mut entropy, &mut secret, &mut public).expect("keygen");
            let message = [0x5a_u8; 8192];
            let mut signature = [0_u8; SlhDsaSha2_192s::SIGNATURE_LEN];
            SlhDsaSha2_192s::sign_deterministic(&secret, &message, &mut signature).expect("sign");
            SlhDsaSha2_192s::verify_signature(&public, &message, &signature).expect("verify");
        })
        .expect("thread");
    handle.join().expect("no panic on a bounded stack");
}
