//! Offline replay of a public CCTV ML-KEM-768 decapsulation vector.
//!
//! Only the raw `dk`, `c` and `K` hex fields are versioned.

use orion_pq::ml_kem::{Ciphertext, DecapsulationKey, MlKem768};

const CORPUS: &str = include_str!("corpus/acvp/cctv_mlkem768.txt");

fn field(name: &str) -> Vec<u8> {
    let line = CORPUS
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{name} = ")))
        .unwrap_or_else(|| panic!("missing {name}"));
    let bytes = line.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = u8::try_from(char::from(pair[0]).to_digit(16).expect("hex digit"))
            .expect("hex nibble");
        let lo = u8::try_from(char::from(pair[1]).to_digit(16).expect("hex digit"))
            .expect("hex nibble");
        out.push((hi << 4) | lo);
    }
    out
}

#[test]
fn cctv_mlkem768_decapsulates_to_locked_secret() {
    let dk_bytes = field("dk");
    let c_bytes = field("c");
    let expected = field("K");
    let dk = DecapsulationKey::try_from_slice(&dk_bytes).expect("dk");
    let ct = Ciphertext::from_slice(&c_bytes).expect("ciphertext");
    let actual = MlKem768::decapsulate_ciphertext(&dk, &ct);
    actual.with_exposed(|bytes| {
        assert_eq!(bytes.as_slice(), expected.as_slice(), "CCTV shared secret");
    });
}
