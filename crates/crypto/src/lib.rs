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
#[cfg(feature = "blake2b")]
pub mod blake2b;
pub mod chacha20_poly1305;
#[cfg(feature = "committing-aead")]
pub mod committing_aead;
pub mod ct;
pub mod error;
pub mod hex;
pub mod hkdf;
pub mod hmac;
#[cfg(feature = "alloc")]
pub mod keyring;
#[cfg(feature = "pbkdf2")]
pub mod pbkdf2;
pub mod rfc_compat;
pub mod sha2;
pub mod sha512;
#[cfg(feature = "alloc")]
pub mod spki;
#[cfg(feature = "stream-aead")]
pub mod stream_aead;

#[cfg(feature = "alloc")]
pub use aad::AadBuilder;
#[cfg(feature = "alloc")]
pub use aead::{
    AeadCipher, BODY_ENCRYPTION_REQUEST_AAD, BODY_ENCRYPTION_RESPONSE_AAD, ENVELOPE_V2_OVERHEAD,
    EnvelopeVersion, fuzz_parse,
};
#[cfg(feature = "alloc")]
pub use base64::{decode_base64, decode_base64url, encode_base64, encode_base64url};
#[cfg(feature = "blake2b")]
pub use blake2b::{Blake2bHasher, blake2b_512, blake2b_mac, verify_blake2b_mac};
#[cfg(feature = "committing-aead")]
pub use committing_aead::{
    COMMITTING_NONCE_LEN, COMMITTING_OVERHEAD, CommittingXChaCha20Poly1305,
};
pub use hex::{ct_hex_decode_into, ct_hex_encode_into};
#[cfg(feature = "alloc")]
pub use hex::{decode_hex, encode_hex};
#[cfg(feature = "pbkdf2")]
pub use pbkdf2::{pbkdf2_hmac_sha256, pbkdf2_hmac_sha512};
#[cfg(feature = "stream-aead")]
pub use stream_aead::{
    ChunkTag, STREAM_CHUNK_OVERHEAD, STREAM_HEADER_LEN, StreamDecryptor, StreamEncryptor,
};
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
