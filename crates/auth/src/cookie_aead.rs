//! AEAD cookie envelope configuration with key rotation support.

use alloc::string::String;
use alloc::vec::Vec;

/// AEAD cookie envelope configuration with a plaintext allowlist.
#[derive(Debug, Clone)]
pub struct CookieAead {
    pub(crate) key_id: u32,
    pub(crate) key: orion_crypto::SecretBytes<32>,
    pub(crate) previous_keys: Vec<(u32, orion_crypto::SecretBytes<32>)>,
    pub(crate) min_accepted_key_id: u32,
    pub(crate) except: Vec<String>,
}

/// Result of opening a cookie envelope: the plaintext value and whether it
/// was sealed under a non-active key (caller should re-seal it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedCookie {
    /// Decrypted (or excepted raw) cookie value.
    pub value: String,
    /// True when the envelope used a previous key and should be re-sealed.
    pub needs_reencrypt: bool,
}

impl CookieAead {
    /// Adds a previous key accepted for opening during rotation.
    #[must_use]
    pub fn with_previous_key(mut self, key_id: u32, key: [u8; 32]) -> Self {
        self.previous_keys.push((key_id, orion_crypto::SecretBytes::new(key)));
        self
    }

    /// Sets the minimum accepted `key_id`, rejecting downgrade envelopes.
    #[must_use]
    pub const fn with_min_accepted_key_id(mut self, minimum: u32) -> Self {
        self.min_accepted_key_id = minimum;
        self
    }

    pub(crate) fn cipher(&self) -> orion_crypto::AeadCipher {
        let mut cipher = orion_crypto::AeadCipher::new(self.key_id, self.key.clone());
        for (key_id, key) in &self.previous_keys {
            cipher = cipher.with_previous_key(*key_id, key.clone());
        }
        cipher.with_min_accepted_key_id(self.min_accepted_key_id)
    }

    /// Creates an envelope config; `except` names stay raw JWT (e.g. `csrf_token`).
    pub fn new(key_id: u32, key: [u8; 32], except: &[&str]) -> Self {
        Self {
            key_id,
            key: orion_crypto::SecretBytes::new(key),
            previous_keys: Vec::new(),
            min_accepted_key_id: 0,
            except: except.iter().map(|name| String::from(*name)).collect(),
        }
    }
}
