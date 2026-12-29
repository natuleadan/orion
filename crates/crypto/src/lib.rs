#![doc = include_str!("../README.md")]

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "alloc")]
pub mod aad;
#[cfg(feature = "alloc")]
pub mod aead;
#[cfg(feature = "alloc")]
pub mod base64;
#[cfg(feature = "alloc")]
pub mod hex;
pub mod chacha20_poly1305;
pub mod ct;
pub mod error;
pub mod hkdf;
pub mod hmac;
#[cfg(feature = "alloc")]
pub mod keyring;
pub mod rfc_compat;
pub mod sha2;
pub mod sha512;
#[cfg(feature = "alloc")]
pub mod spki;

#[cfg(feature = "alloc")]
pub use aad::AadBuilder;
#[cfg(feature = "alloc")]
pub use aead::{
    AeadCipher, BODY_ENCRYPTION_REQUEST_AAD, BODY_ENCRYPTION_RESPONSE_AAD, ENVELOPE_V2_OVERHEAD,
    EnvelopeVersion, fuzz_parse,
};
#[cfg(feature = "alloc")]
pub use base64::{decode_base64, decode_base64url, encode_base64, encode_base64url};
#[cfg(feature = "alloc")]
pub use hex::{decode_hex, encode_hex};
pub use chacha20_poly1305::{
    chacha20_poly1305_open_in_place, chacha20_poly1305_seal_in_place, hchacha20,
    xchacha20_poly1305_open_in_place, xchacha20_poly1305_seal_in_place,
};
#[cfg(feature = "alloc")]
pub use ct::SecretBox;
pub use ct::{SecretBytes, ct_eq};
pub use error::CryptoError;
pub use hkdf::{
    hkdf_sha384, hkdf_sha384_expand, hkdf_sha384_extract, hkdf_sha512, hkdf_sha512_expand,
    hkdf_sha512_extract,
};
pub use hmac::{
    HmacSha256, HmacSha384, HmacSha512, hkdf_sha256, hkdf_sha256_expand, hkdf_sha256_extract,
    hmac_sha256, hmac_sha384, hmac_sha512, verify_hmac_sha256, verify_hmac_sha384,
    verify_hmac_sha512,
};
#[cfg(feature = "alloc")]
pub use keyring::{KeyRing, KeyRingError};
pub use sha2::{DigestChain, Sha256Hasher, sha256};
#[cfg(feature = "alloc")]
pub use spki::{spki_fingerprint, verify_spki_pin};
pub use sha512::{Sha384Hasher, Sha512Hasher, sha384, sha512};
