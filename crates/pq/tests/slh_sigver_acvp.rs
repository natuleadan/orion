//! Public NIST ACVP `sigVer` vectors for SLH-DSA, within `MAX_MESSAGE`.
//!
//! Only raw hex fields are versioned; invalid signatures must be rejected.

use orion_pq::slh_dsa::{
    SlhDsaSha2_128f, SlhDsaSha2_128s, SlhDsaSha2_192f, SlhDsaSha2_192s, SlhDsaSha2_256f,
    SlhDsaSha2_256s, SlhDsaShake128f, SlhDsaShake128s, SlhDsaShake192f, SlhDsaShake192s,
    SlhDsaShake256f, SlhDsaShake256s,
};

const CORPUS: &str = include_str!("corpus/acvp/slh_sigver.txt");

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
    ($set:expr, $scheme:ty) => {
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
                let accepted = <$scheme>::verify_signature(&public, &message, &signature).is_ok();
                assert_eq!(
                    accepted,
                    fields[5] == "1",
                    "verdict mismatch for {} case {cases}",
                    $set
                );
                cases += 1;
            }
            assert!(cases > 0, "sigVer cases for {}", $set);
        }
    };
}

mod sha2_128f {
    use super::*;
    sigver!("SLH-DSA-SHA2-128f", SlhDsaSha2_128f);
}

mod sha2_128s {
    use super::*;
    sigver!("SLH-DSA-SHA2-128s", SlhDsaSha2_128s);
}

mod sha2_192f {
    use super::*;
    sigver!("SLH-DSA-SHA2-192f", SlhDsaSha2_192f);
}

mod sha2_192s {
    use super::*;
    sigver!("SLH-DSA-SHA2-192s", SlhDsaSha2_192s);
}

mod sha2_256f {
    use super::*;
    sigver!("SLH-DSA-SHA2-256f", SlhDsaSha2_256f);
}

mod sha2_256s {
    use super::*;
    sigver!("SLH-DSA-SHA2-256s", SlhDsaSha2_256s);
}

mod shake_128f {
    use super::*;
    sigver!("SLH-DSA-SHAKE-128f", SlhDsaShake128f);
}

mod shake_128s {
    use super::*;
    sigver!("SLH-DSA-SHAKE-128s", SlhDsaShake128s);
}

mod shake_192f {
    use super::*;
    sigver!("SLH-DSA-SHAKE-192f", SlhDsaShake192f);
}

mod shake_192s {
    use super::*;
    sigver!("SLH-DSA-SHAKE-192s", SlhDsaShake192s);
}

mod shake_256f {
    use super::*;
    sigver!("SLH-DSA-SHAKE-256f", SlhDsaShake256f);
}

mod shake_256s {
    use super::*;
    sigver!("SLH-DSA-SHAKE-256s", SlhDsaShake256s);
}
