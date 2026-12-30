#![doc = include_str!("../README.md")]

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "ml-kem")]
pub mod compress;
#[cfg(feature = "ml-dsa")]
pub mod dsa_core;
#[cfg(feature = "ml-dsa")]
pub mod dsa_encode;
#[cfg(feature = "ml-dsa")]
pub mod dsa_generic;
#[cfg(feature = "ml-dsa")]
pub mod dsa_ntt;
#[cfg(feature = "ml-dsa")]
pub mod dsa_poly;
#[cfg(feature = "ml-dsa")]
pub mod dsa_round;
#[cfg(feature = "ml-dsa")]
pub mod dsa_sample;
#[cfg(feature = "ed25519")]
pub mod ed25519;
#[cfg(feature = "ed25519")]
mod ed25519_scalar;
pub mod error;
pub mod fake;
#[cfg(any(feature = "x25519", feature = "ed25519"))]
mod field;
#[cfg(feature = "ml-dsa")]
pub mod fuzz_api;
#[cfg(feature = "hpke")]
pub mod hpke;
#[cfg(feature = "hybrid-sig")]
pub mod hybrid_sig;
#[cfg(feature = "ml-kem")]
mod k_pke;
#[cfg(feature = "ml-kem")]
pub mod kem;
#[cfg(feature = "ml-dsa")]
pub mod ml_dsa;
#[cfg(feature = "ml-dsa")]
pub mod ml_dsa_engine;
#[cfg(feature = "ml-dsa")]
pub mod ml_dsa_extra;
#[cfg(feature = "ml-dsa")]
pub mod ml_dsa_levels;
#[cfg(feature = "ml-kem")]
pub mod ml_kem;
#[cfg(feature = "ml-kem")]
pub mod ml_kem_core;
#[cfg(feature = "ml-kem")]
pub mod ntt;
#[cfg(feature = "ml-kem")]
pub mod poly;
#[cfg(feature = "ml-kem")]
pub mod sample;
#[cfg(feature = "ml-kem")]
pub mod seed_keys;
pub mod shake;
#[cfg(feature = "slh-dsa")]
pub mod signature_adapter;
#[cfg(feature = "slh-dsa")]
pub mod slh_dsa;
#[cfg(feature = "slh-dsa")]
pub mod slh_engine;
#[cfg(feature = "slh-dsa")]
pub mod slh_params;
#[cfg(any(test, feature = "test-util"))]
pub mod test_util;
pub mod traits;
pub mod typed_keys;
#[cfg(feature = "x25519")]
pub mod x25519;
#[cfg(feature = "xwing")]
pub mod xwing;
pub mod zeroize;

#[cfg(feature = "ed25519")]
pub use ed25519::Ed25519;
pub use error::PqError;
#[cfg(feature = "ml-dsa")]
pub use fuzz_api::dsa_fuzz_parse;
#[cfg(feature = "hpke")]
pub use hpke::{HPKE_TAG_LEN, HpkeReceiver, HpkeSender, HpkeX25519, HpkeXWing};
#[cfg(feature = "hybrid-sig")]
pub use hybrid_sig::{MlDsa44Ed25519, MlDsa65Ed25519};
#[cfg(feature = "ml-dsa")]
pub use ml_dsa::MlDsa65;
#[cfg(feature = "ml-dsa")]
pub use ml_dsa_extra::{MlDsa44, MlDsa87};
#[cfg(feature = "x25519")]
pub use x25519::{X25519PublicKey, X25519SecretKey, x25519};
pub use zeroize::{Zeroize, wipe_bytes};
