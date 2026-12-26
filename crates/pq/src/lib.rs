#![doc = include_str!("../README.md")]

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod compress;
pub mod dsa_core;
pub mod dsa_encode;
pub mod dsa_generic;
pub mod dsa_ntt;
pub mod dsa_poly;
pub mod dsa_round;
pub mod dsa_sample;
pub mod error;
pub mod fake;
pub mod fuzz_api;
mod k_pke;
pub mod kem;
mod field;
pub mod ml_dsa;
pub mod ml_dsa_engine;
pub mod ml_dsa_extra;
pub mod ml_dsa_levels;
pub mod ml_kem;
pub mod ml_kem_core;
pub mod ntt;
pub mod poly;
pub mod sample;
pub mod shake;
pub mod slh_dsa;
pub mod slh_engine;
pub mod slh_params;
pub mod seed_keys;
pub mod signature_adapter;
pub mod traits;
pub mod typed_keys;
#[cfg(any(test, feature = "test-util"))]
pub mod test_util;
pub mod x25519;
pub mod xwing;
pub mod zeroize;

pub use error::PqError;
pub use fuzz_api::dsa_fuzz_parse;
pub use ml_dsa_extra::{MlDsa44, MlDsa87};
pub use ml_dsa::MlDsa65;
pub use x25519::{X25519PublicKey, X25519SecretKey, x25519};
pub use zeroize::{Zeroize, wipe_bytes};
