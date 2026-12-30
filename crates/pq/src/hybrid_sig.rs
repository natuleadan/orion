//! Composite post-quantum + classical signatures (`ML-DSA + Ed25519`).
//!
//! Both components sign a domain-separated `SHA-512` pre-binding digest that
//! commits to the algorithm identifier, both public keys, and `SHA-512(message)`.
//! Verification is fail-closed: both signatures must validate independently
//! over the bound digest, preventing component stripping or cross-key replay.

use orion_crypto::Sha512Hasher;

use crate::ed25519::{
    ED25519_PUBLIC_KEY_LEN, ED25519_SECRET_KEY_LEN, ED25519_SIGNATURE_LEN, Ed25519,
};
use crate::error::PqError;
use crate::ml_dsa::MlDsa65;
use crate::ml_dsa_extra::MlDsa44;
use crate::traits::{EntropySource, PqSignature};
use crate::zeroize::Zeroing;

const DOMAIN_MLDSA65_ED25519: &[u8] = b"orion.composite.mldsa65-ed25519.v1\0";
const DOMAIN_MLDSA44_ED25519: &[u8] = b"orion.composite.mldsa44-ed25519.v1\0";

/// Composite `ML-DSA-65 + Ed25519` signature scheme (NIST Level 3 + classical 128-bit).
#[derive(Debug, Clone, Copy)]
pub struct MlDsa65Ed25519;

/// Composite `ML-DSA-44 + Ed25519` signature scheme (NIST Level 2 + classical 128-bit).
#[derive(Debug, Clone, Copy)]
pub struct MlDsa44Ed25519;

/// Computes the domain-separated 64-byte pre-binding digest over both public keys and message.
fn composite_digest(domain: &[u8], pq_public: &[u8], ed_public: &[u8], message: &[u8]) -> [u8; 64] {
    let mut msg_hasher = Sha512Hasher::new();
    msg_hasher.update(message);
    let msg_digest = msg_hasher.finalize();

    let mut binder = Sha512Hasher::new();
    binder.update(domain);
    binder.update(pq_public);
    binder.update(ed_public);
    binder.update(&msg_digest);
    binder.finalize()
}

fn generate_composite<Pq: PqSignature>(
    entropy: &mut dyn EntropySource,
    secret_key_out: &mut [u8],
    public_key_out: &mut [u8],
) -> Result<(), PqError> {
    let secret_len = Pq::SECRET_KEY_LEN + ED25519_SECRET_KEY_LEN + Pq::PUBLIC_KEY_LEN;
    let public_len = Pq::PUBLIC_KEY_LEN + ED25519_PUBLIC_KEY_LEN;
    if secret_key_out.len() != secret_len || public_key_out.len() != public_len {
        return Err(PqError::InvalidLength);
    }
    let (lattice_secret, rest_secret) = secret_key_out.split_at_mut(Pq::SECRET_KEY_LEN);
    let (curve_secret, lattice_pub_slot) = rest_secret.split_at_mut(ED25519_SECRET_KEY_LEN);
    let (lattice_public, curve_public) = public_key_out.split_at_mut(Pq::PUBLIC_KEY_LEN);
    Pq::generate(entropy, lattice_secret, lattice_public)?;
    Ed25519::generate(entropy, curve_secret, curve_public)?;
    lattice_pub_slot.copy_from_slice(lattice_public);
    Ok(())
}

fn sign_composite<Pq: PqSignature>(
    domain: &[u8],
    secret_key: &[u8],
    message: &[u8],
    signature_out: &mut [u8],
) -> Result<(), PqError> {
    let secret_len = Pq::SECRET_KEY_LEN + ED25519_SECRET_KEY_LEN + Pq::PUBLIC_KEY_LEN;
    let signature_len = Pq::SIGNATURE_LEN + ED25519_SIGNATURE_LEN;
    if secret_key.len() != secret_len || signature_out.len() != signature_len {
        return Err(PqError::InvalidLength);
    }
    let (lattice_secret, rest_secret) = secret_key.split_at(Pq::SECRET_KEY_LEN);
    let (curve_secret, lattice_public) = rest_secret.split_at(ED25519_SECRET_KEY_LEN);
    let Ok(curve_seed) = <[u8; ED25519_SECRET_KEY_LEN]>::try_from(curve_secret) else {
        return Err(PqError::InvalidLength);
    };
    let curve_seed = Zeroing(curve_seed);
    let curve_public = Ed25519::public_key_from_seed(&curve_seed);
    let bound = composite_digest(domain, lattice_public, &curve_public, message);

    let (lattice_sig_out, curve_sig_out) = signature_out.split_at_mut(Pq::SIGNATURE_LEN);
    Pq::sign(lattice_secret, &bound, lattice_sig_out)?;
    Ed25519::sign(curve_secret, &bound, curve_sig_out)?;
    Ok(())
}

fn verify_composite<Pq: PqSignature>(
    domain: &[u8],
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), PqError> {
    let public_len = Pq::PUBLIC_KEY_LEN + ED25519_PUBLIC_KEY_LEN;
    let signature_len = Pq::SIGNATURE_LEN + ED25519_SIGNATURE_LEN;
    if public_key.len() != public_len || signature.len() != signature_len {
        return Err(PqError::InvalidLength);
    }
    let (lattice_public, curve_public) = public_key.split_at(Pq::PUBLIC_KEY_LEN);
    let (lattice_sig, curve_sig) = signature.split_at(Pq::SIGNATURE_LEN);
    let bound = composite_digest(domain, lattice_public, curve_public, message);

    let curve_verdict = Ed25519::verify(curve_public, &bound, curve_sig);
    let lattice_verdict = Pq::verify(lattice_public, &bound, lattice_sig);
    match (curve_verdict, lattice_verdict) {
        (Ok(()), Ok(())) => Ok(()),
        _ => Err(PqError::InvalidSignature),
    }
}

impl PqSignature for MlDsa65Ed25519 {
    const PUBLIC_KEY_LEN: usize = MlDsa65::PUBLIC_KEY_LEN + ED25519_PUBLIC_KEY_LEN;
    const SECRET_KEY_LEN: usize =
        MlDsa65::SECRET_KEY_LEN + ED25519_SECRET_KEY_LEN + MlDsa65::PUBLIC_KEY_LEN;
    const SIGNATURE_LEN: usize = MlDsa65::SIGNATURE_LEN + ED25519_SIGNATURE_LEN;

    fn generate(
        entropy: &mut dyn EntropySource,
        secret_key_out: &mut [u8],
        public_key_out: &mut [u8],
    ) -> Result<(), PqError> {
        generate_composite::<MlDsa65>(entropy, secret_key_out, public_key_out)
    }

    fn sign(
        secret_key: &[u8],
        message: &[u8],
        signature_out: &mut [u8],
    ) -> Result<(), PqError> {
        sign_composite::<MlDsa65>(DOMAIN_MLDSA65_ED25519, secret_key, message, signature_out)
    }

    fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), PqError> {
        verify_composite::<MlDsa65>(DOMAIN_MLDSA65_ED25519, public_key, message, signature)
    }
}

impl PqSignature for MlDsa44Ed25519 {
    const PUBLIC_KEY_LEN: usize = MlDsa44::PUBLIC_KEY_LEN + ED25519_PUBLIC_KEY_LEN;
    const SECRET_KEY_LEN: usize =
        MlDsa44::SECRET_KEY_LEN + ED25519_SECRET_KEY_LEN + MlDsa44::PUBLIC_KEY_LEN;
    const SIGNATURE_LEN: usize = MlDsa44::SIGNATURE_LEN + ED25519_SIGNATURE_LEN;

    fn generate(
        entropy: &mut dyn EntropySource,
        secret_key_out: &mut [u8],
        public_key_out: &mut [u8],
    ) -> Result<(), PqError> {
        generate_composite::<MlDsa44>(entropy, secret_key_out, public_key_out)
    }

    fn sign(
        secret_key: &[u8],
        message: &[u8],
        signature_out: &mut [u8],
    ) -> Result<(), PqError> {
        sign_composite::<MlDsa44>(DOMAIN_MLDSA44_ED25519, secret_key, message, signature_out)
    }

    fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), PqError> {
        verify_composite::<MlDsa44>(DOMAIN_MLDSA44_ED25519, public_key, message, signature)
    }
}
