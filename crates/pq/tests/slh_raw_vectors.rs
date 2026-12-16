//! Byte-exact ACVP keyGen vectors for all twelve SLH-DSA parameter sets.
//!
//! The raw hex corpus is versioned under `corpus/acvp/slh_keygen_raw.txt`
//! so every public and secret key is compared literally, not by digest.

use orion_pq::slh_dsa;

const RAW: &str = include_str!("corpus/acvp/slh_keygen_raw.txt");

fn hex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "even hex length");
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    for pair in bytes.as_chunks::<2>().0 {
        let high = digit(pair[0]);
        let low = digit(pair[1]);
        out.push((high << 4) | low);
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

macro_rules! raw_kat {
    ($name:ident, $set:expr, $scheme:ty) => {
        #[test]
        fn $name() {
            let line = RAW
                .lines()
                .find(|line| line.starts_with(concat!($set, "|")))
                .unwrap_or_else(|| panic!("missing vector for {}", $set));
            let fields: Vec<&str> = line.split('|').collect();
            assert_eq!(fields.len(), 6, "seeded keygen record");
            let seed = hex(fields[1]);
            let prf = hex(fields[2]);
            let pk_seed = hex(fields[3]);
            let want_pk = hex(fields[4]);
            let want_sk = hex(fields[5]);
            let mut got_sk = vec![0_u8; <$scheme>::SECRET_KEY_LEN];
            let mut got_pk = vec![0_u8; <$scheme>::PUBLIC_KEY_LEN];
            <$scheme>::generate_from_seeds(&seed, &prf, &pk_seed, &mut got_sk, &mut got_pk)
                .expect("keygen");
            assert_eq!(got_pk, want_pk, "public key mismatch");
            assert_eq!(got_sk, want_sk, "secret key mismatch");
        }
    };
}

raw_kat!(sha2_128s, "SLH-DSA-SHA2-128s", slh_dsa::SlhDsaSha2_128s);
raw_kat!(sha2_128f, "SLH-DSA-SHA2-128f", slh_dsa::SlhDsaSha2_128f);
raw_kat!(sha2_192s, "SLH-DSA-SHA2-192s", slh_dsa::SlhDsaSha2_192s);
raw_kat!(sha2_192f, "SLH-DSA-SHA2-192f", slh_dsa::SlhDsaSha2_192f);
raw_kat!(sha2_256s, "SLH-DSA-SHA2-256s", slh_dsa::SlhDsaSha2_256s);
raw_kat!(sha2_256f, "SLH-DSA-SHA2-256f", slh_dsa::SlhDsaSha2_256f);
raw_kat!(shake_128s, "SLH-DSA-SHAKE-128s", slh_dsa::SlhDsaShake128s);
raw_kat!(shake_128f, "SLH-DSA-SHAKE-128f", slh_dsa::SlhDsaShake128f);
raw_kat!(shake_192s, "SLH-DSA-SHAKE-192s", slh_dsa::SlhDsaShake192s);
raw_kat!(shake_192f, "SLH-DSA-SHAKE-192f", slh_dsa::SlhDsaShake192f);
raw_kat!(shake_256s, "SLH-DSA-SHAKE-256s", slh_dsa::SlhDsaShake256s);
raw_kat!(shake_256f, "SLH-DSA-SHAKE-256f", slh_dsa::SlhDsaShake256f);
