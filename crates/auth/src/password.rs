//! Argon2id password hashing behind the `argon2` feature.
//!
//! The default build stays zero-dependency: this module compiles
//! only when the consumer enables the `argon2` feature, and the salt
//! always comes from the consumer's [`EntropySource`] port, never
//! from a system RNG inside the core.

use alloc::string::{String, ToString};

use argon2::password_hash::{ParamsString, PasswordHash, PasswordHasher as Argon2Hasher, SaltString};
use argon2::PasswordVerifier;
use argon2::{Algorithm, Argon2, Version};

pub use argon2::Params;
use orion_contracts::EntropySource;

use crate::error::AccessFailure;
use crate::router::PasswordHasher;

/// Salt length in bytes for newly created hashes.
pub const PASSWORD_SALT_LEN: usize = 16;

/// Memory cost in KiB for the default Argon2id parameters.
pub const DEFAULT_M_COST_KIB: u32 = 19_456;

/// Time cost for the default Argon2id parameters.
pub const DEFAULT_T_COST: u32 = 2;

/// Parallelism for the default Argon2id parameters.
pub const DEFAULT_P_COST: u32 = 1;

/// Argon2id password hasher with consumer-supplied entropy.
///
/// Creation is an inherent method because only the concrete hasher
/// owns the entropy source; verification goes through the shared
/// [`PasswordHasher`] port so consumers can swap implementations.
/// Through that port the entropy source must also be `Send + Sync`;
/// a `!Sync` source can still drive the inherent creation method.
/// Deterministic entropy in tests is a test double only — a
/// production `EntropySource` must be backed by a CSPRNG.
///
/// # Examples
///
/// ```
/// use orion_auth::password::Argon2idPasswordHasher;
/// use orion_auth::PasswordHasher;
/// use orion_contracts::EntropySource;
///
/// struct FixedEntropy(u8);
/// impl EntropySource for FixedEntropy {
///     fn fill_bytes(&mut self, dest: &mut [u8]) {
///         dest.fill(self.0);
///     }
/// }
///
/// let mut hasher = Argon2idPasswordHasher::new(FixedEntropy(7));
/// let encoded = hasher.hash_password("correct horse battery staple")?;
/// assert_eq!(hasher.verify("correct horse battery staple", &encoded), (true, false));
/// # Ok::<(), orion_auth::AccessFailure>(())
/// ```
#[derive(Debug)]
pub struct Argon2idPasswordHasher<E> {
    entropy: E,
    params: Params,
}

impl<E: EntropySource> Argon2idPasswordHasher<E> {
    /// Creates a hasher with the default Argon2id parameters.
    ///
    /// # Panics
    ///
    /// Panics if the compiled-in default parameters become invalid,
    /// which the test suite pins against upstream defaults changing.
    #[must_use]
    pub fn new(entropy: E) -> Self {
        let params = Params::new(DEFAULT_M_COST_KIB, DEFAULT_T_COST, DEFAULT_P_COST, None)
            .expect("default Argon2id parameters are valid by construction");
        Self { entropy, params }
    }

    /// Creates a hasher with explicit Argon2 parameters.
    #[must_use]
    pub fn with_params(entropy: E, params: Params) -> Self {
        Self { entropy, params }
    }

    /// Returns the parameters used for new hashes.
    #[must_use]
    pub fn params(&self) -> &Params {
        &self.params
    }

    /// Hashes `password` into a PHC string with a fresh salt.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::PasswordHashFailed`] when the salt cannot
    /// be encoded or Argon2 rejects the parameters.
    #[expect(
        clippy::map_err_ignore,
        reason = "sanitized public error; upstream cause intentionally not exposed"
    )]
    pub fn hash_password(&mut self, password: &str) -> Result<String, AccessFailure> {
        let mut salt_bytes = [0u8; PASSWORD_SALT_LEN];
        self.entropy.fill_bytes(&mut salt_bytes);
        let salt = SaltString::encode_b64(&salt_bytes)
            .map_err(|_| AccessFailure::PasswordHashFailed)?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, self.params.clone());
        let hash = argon2
            .hash_password(password.as_bytes(), &salt)
            .map_err(|_| AccessFailure::PasswordHashFailed)?;
        Ok(hash.to_string())
    }

    fn dummy_hash(&self, password: &str) {
        // Fixed zero salt: Argon2 cost does not depend on the salt
        // value and the output is discarded, so this stays a real
        // constant-cost computation without consuming entropy.
        let salt_bytes = [0u8; PASSWORD_SALT_LEN];
        let salt = SaltString::encode_b64(&salt_bytes)
            .expect("16-byte dummy salt encodes by construction");
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, self.params.clone());
        let _ = argon2.hash_password(password.as_bytes(), &salt);
    }
}

impl<E: EntropySource + Send + Sync> PasswordHasher for Argon2idPasswordHasher<E> {
    fn verify(&self, password: &str, encoded_hash: &str) -> (bool, bool) {
        let Ok(parsed) = PasswordHash::new(encoded_hash) else {
            return (false, false);
        };
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, self.params.clone());
        let valid = argon2.verify_password(password.as_bytes(), &parsed).is_ok();
        let expected_params = ParamsString::try_from(&self.params);
        let outdated = parsed.algorithm != Algorithm::Argon2id.ident()
            || parsed.version.is_some_and(|version| version != Version::V0x13.into())
            || expected_params.map_or(true, |expected| expected != parsed.params);
        (valid, valid && outdated)
    }

    fn dummy_verify(&self, password: &str) {
        self.dummy_hash(password);
    }
}

#[cfg(test)]
mod tests {
    use super::Argon2idPasswordHasher;
    use crate::PasswordHasher;
    use argon2::Params;
    use orion_contracts::EntropySource;

    struct CounterEntropy(u8);

    impl EntropySource for CounterEntropy {
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            dest.fill(self.0);
            self.0 = self.0.wrapping_add(1);
        }
    }

    fn hasher() -> Argon2idPasswordHasher<CounterEntropy> {
        let params = Params::new(1_024, 1, 1, None).expect("cheap test params");
        Argon2idPasswordHasher::with_params(CounterEntropy(3), params)
    }

    #[test]
    fn hash_round_trip_verifies_and_wrong_password_fails() {
        let mut hasher = hasher();
        let encoded = hasher
            .hash_password("correct horse battery staple")
            .expect("hash creation succeeds");
        assert!(encoded.starts_with("$argon2id$"), "PHC format: {encoded}");
        assert_eq!(hasher.verify("correct horse battery staple", &encoded), (true, false));
        assert_eq!(hasher.verify("wrong password", &encoded), (false, false));
    }

    #[test]
    fn fresh_salts_produce_distinct_hashes() {
        let mut hasher = hasher();
        let first = hasher.hash_password("same password").expect("first hash");
        let second = hasher.hash_password("same password").expect("second hash");
        assert_ne!(first, second, "each hash draws a fresh salt");
        assert_eq!(hasher.verify("same password", &first), (true, false));
        assert_eq!(hasher.verify("same password", &second), (true, false));
    }

    #[test]
    fn outdated_parameters_report_needs_rehash() {
        let mut weak = Argon2idPasswordHasher::with_params(
            CounterEntropy(9),
            Params::new(1_024, 1, 1, None).expect("cheap test params"),
        );
        let encoded = weak.hash_password("hunter2").expect("weak hash");
        let strong = Argon2idPasswordHasher::with_params(
            CounterEntropy(3),
            Params::new(4_096, 2, 1, None).expect("stronger test params"),
        );
        assert_eq!(
            strong.verify("hunter2", &encoded),
            (true, true),
            "valid hash under weaker params needs rehash"
        );
    }

    #[test]
    fn new_uses_the_default_policy_parameters() {
        let hasher = Argon2idPasswordHasher::new(CounterEntropy(1));
        assert_eq!(hasher.params().m_cost(), super::DEFAULT_M_COST_KIB);
        assert_eq!(hasher.params().t_cost(), super::DEFAULT_T_COST);
        assert_eq!(hasher.params().p_cost(), super::DEFAULT_P_COST);
    }

    #[test]
    fn legacy_version_and_foreign_algorithm_report_rehash() {
        use alloc::string::ToString;
        use argon2::password_hash::{PasswordHasher as Argon2Hasher, SaltString};
        use argon2::{Algorithm, Argon2, Version};

        let verifier = hasher();
        let salt = SaltString::encode_b64(&[9u8; 16]).expect("salt encodes");
        let cheap = Params::new(1_024, 1, 1, None).expect("cheap params");

        let legacy = Argon2::new(Algorithm::Argon2id, Version::V0x10, cheap.clone())
            .hash_password(b"hunter2", &salt)
            .expect("legacy hash")
            .to_string();
        assert_eq!(
            verifier.verify("hunter2", &legacy),
            (true, true),
            "valid hash stored at version 0x10 needs rehash to 0x13"
        );

        let foreign = Argon2::new(Algorithm::Argon2i, Version::V0x13, cheap)
            .hash_password(b"hunter2", &salt)
            .expect("foreign algorithm hash")
            .to_string();
        assert_eq!(
            verifier.verify("hunter2", &foreign),
            (true, true),
            "valid hash under a foreign algorithm needs rehash"
        );
    }

    #[test]
    fn published_argon2id_phc_vector_verifies_and_requests_rehash() {
        let verifier = Argon2idPasswordHasher::new(CounterEntropy(1));
        let known = "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc";
        assert_eq!(verifier.verify("password", known), (true, true), "known PHC vector verifies and differs from default params");
        assert_eq!(verifier.verify("wrong", known), (false, false), "wrong password never verifies");
        let mut fresh = Argon2idPasswordHasher::new(CounterEntropy(2));
        let own = fresh.hash_password("password").expect("fresh hash");
        assert_eq!(verifier.verify("password", &own), (true, false), "own default hash needs no rehash");
    }

    #[test]
    fn malformed_hash_never_verifies_and_dummy_runs() {
        let hasher = hasher();
        assert_eq!(hasher.verify("anything", "not-a-phc-string"), (false, false));
        assert_eq!(hasher.verify("anything", ""), (false, false));
        hasher.dummy_verify("unknown account password");
    }
}
