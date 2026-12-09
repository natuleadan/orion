//! FIPS 203 key-validation vectors for ML-KEM-512/768/1024.
//!
//! Every level rejects unreduced `ek` coefficients (section 7.2) and a
//! corrupted embedded `H(ek)` in `dk` (section 7.3), on the raw product
//! path and through the typed key constructors.

use orion_pq::fake::CounterEntropy;
use orion_pq::kem::{MlKem1024, MlKem512};
use orion_pq::ml_kem::{
    DecapsulationKey, DecapsulationKey1024, DecapsulationKey512, EncapsulationKey,
    EncapsulationKey1024, EncapsulationKey512, MlKem768,
};
use orion_pq::traits::PqKem;
use orion_pq::PqError;

const Q: u16 = 3329;

/// Packs one 12-bit coefficient into its little-endian three-byte form.
fn coefficient(value: u16) -> [u8; 3] {
    let low = u8::try_from(value & 0xff).expect("low byte fits");
    let high = u8::try_from((value >> 8) & 0x0f).expect("high byte fits");
    [low, high, 0]
}

/// Generates a valid `(ek, dk)` pair through the product-path trait.
fn key_pair<P: PqKem>(seed: u64) -> (Vec<u8>, Vec<u8>) {
    let mut entropy = CounterEntropy::new(seed);
    let mut dk = vec![0_u8; P::DECAPSULATION_KEY_LEN];
    let mut ek = vec![0_u8; P::ENCAPSULATION_KEY_LEN];
    P::generate(&mut entropy, &mut dk, &mut ek).expect("key generation");
    (ek, dk)
}

macro_rules! level_vectors {
    ($module:ident, $tag:expr, $level:ty, $ek_len:expr, $dk_len:expr, $ct_len:expr, $prefix:expr) => {
        mod $module {
            use super::*;

            #[test]
            fn encapsulation_key_rejects_unreduced_coefficients() {
                let (valid, _) = key_pair::<$level>(3);
                assert_eq!(valid.len(), $ek_len, concat!($tag, " generated ek length"));
                let mut ct = vec![0_u8; $ct_len];
                let mut ss = vec![0_u8; 32];
                assert!(
                    <$level as PqKem>::encapsulate(
                        &valid,
                        &mut CounterEntropy::new(5),
                        &mut ct,
                        &mut ss
                    )
                    .is_ok(),
                    concat!($tag, " valid ek accepted")
                );

                for (label, value) in [("q", Q), ("q+1", Q + 1), ("0xfff", 0x0fff_u16)] {
                    let mut bad = valid.clone();
                    bad[..3].copy_from_slice(&coefficient(value));
                    let err = <$level as PqKem>::encapsulate(
                        &bad,
                        &mut CounterEntropy::new(5),
                        &mut ct,
                        &mut ss,
                    )
                    .err();
                    assert_eq!(
                        err,
                        Some(PqError::InvalidEncoding),
                        concat!($tag, " rejects coefficient {}"),
                        label
                    );
                }

                let all_ff = vec![0xff_u8; $ek_len];
                assert_eq!(
                    <$level as PqKem>::encapsulate(
                        &all_ff,
                        &mut CounterEntropy::new(5),
                        &mut ct,
                        &mut ss
                    )
                    .err(),
                    Some(PqError::InvalidEncoding),
                    concat!($tag, " rejects all-0xff ek")
                );
                assert_eq!(
                    <$level as PqKem>::encapsulate(
                        &valid[..$ek_len - 1],
                        &mut CounterEntropy::new(5),
                        &mut ct,
                        &mut ss
                    )
                    .err(),
                    Some(PqError::InvalidLength),
                    concat!($tag, " rejects short ek")
                );
                let mut long = valid.clone();
                long.push(0);
                assert_eq!(
                    <$level as PqKem>::encapsulate(
                        &long,
                        &mut CounterEntropy::new(5),
                        &mut ct,
                        &mut ss
                    )
                    .err(),
                    Some(PqError::InvalidLength),
                    concat!($tag, " rejects long ek")
                );
            }

            #[test]
            fn decapsulation_key_rejects_corrupt_hash_and_embedded_key() {
                let (_, dk) = key_pair::<$level>(7);
                assert_eq!(dk.len(), $dk_len, concat!($tag, " generated dk length"));
                let ct = vec![0_u8; $ct_len];
                let mut ss = vec![0_u8; 32];
                assert!(
                    <$level as PqKem>::decapsulate(&dk, &ct, &mut ss).is_ok(),
                    concat!($tag, " valid dk accepted")
                );

                let hash_at = $prefix + $ek_len;
                let mut bad_hash = dk.clone();
                bad_hash[hash_at] ^= 1;
                assert_eq!(
                    <$level as PqKem>::decapsulate(&bad_hash, &ct, &mut ss).err(),
                    Some(PqError::InvalidEncoding),
                    concat!($tag, " rejects corrupt H(ek)")
                );

                let mut bad_hash_end = dk.clone();
                bad_hash_end[hash_at + 31] ^= 1;
                assert_eq!(
                    <$level as PqKem>::decapsulate(&bad_hash_end, &ct, &mut ss).err(),
                    Some(PqError::InvalidEncoding),
                    concat!($tag, " rejects corrupt H(ek) last byte")
                );

                let mut bad_embedded = dk.clone();
                bad_embedded[$prefix] ^= 1;
                assert_eq!(
                    <$level as PqKem>::decapsulate(&bad_embedded, &ct, &mut ss).err(),
                    Some(PqError::InvalidEncoding),
                    concat!($tag, " rejects corrupt embedded ek")
                );

                assert_eq!(
                    <$level as PqKem>::decapsulate(&dk[..$dk_len - 1], &ct, &mut ss).err(),
                    Some(PqError::InvalidLength),
                    concat!($tag, " rejects short dk")
                );
                let mut long = dk.clone();
                long.push(0);
                assert_eq!(
                    <$level as PqKem>::decapsulate(&long, &ct, &mut ss).err(),
                    Some(PqError::InvalidLength),
                    concat!($tag, " rejects long dk")
                );
            }
        }
    };
}

level_vectors!(k512, "512", MlKem512, 800, 1632, 768, 768);
level_vectors!(k768, "768", MlKem768, 1184, 2400, 1088, 1152);
level_vectors!(k1024, "1024", MlKem1024, 1568, 3168, 1568, 1536);

#[test]
fn typed_key_constructors_cover_all_levels() {
    let (ek768, dk768) = key_pair::<MlKem768>(11);
    assert!(EncapsulationKey::from_slice(&ek768).is_ok(), "768 typed ek");
    assert!(DecapsulationKey::try_from_slice(&dk768).is_ok(), "768 typed dk");

    let (ek512, dk512) = key_pair::<MlKem512>(12);
    assert!(EncapsulationKey512::from_slice(&ek512).is_ok(), "512 typed ek");
    assert!(DecapsulationKey512::try_from_slice(&dk512).is_ok(), "512 typed dk");

    let (ek1024, dk1024) = key_pair::<MlKem1024>(13);
    assert!(EncapsulationKey1024::from_slice(&ek1024).is_ok(), "1024 typed ek");
    assert!(DecapsulationKey1024::try_from_slice(&dk1024).is_ok(), "1024 typed dk");

    let mut unreduced_ek = ek512;
    unreduced_ek[..3].copy_from_slice(&coefficient(Q));
    assert_eq!(
        EncapsulationKey512::from_slice(&unreduced_ek).err(),
        Some(PqError::InvalidEncoding),
        "512 typed ek rejects coefficient q"
    );

    let mut corrupt_dk = dk1024;
    corrupt_dk[1536 + 1568] ^= 1;
    assert_eq!(
        DecapsulationKey1024::try_from_slice(&corrupt_dk).err(),
        Some(PqError::InvalidEncoding),
        "1024 typed dk rejects corrupt H(ek)"
    );
}
