//! 64-bit sliding replay window with `u64::MAX` key rotation and signed anti-rollback manifests.

#[cfg(feature = "hmac")]
use orion_contracts::ProtocolVersion;

use crate::error::WireError;

/// 64-bit sliding bitmap anti-replay window with explicit `u64::MAX` rotation lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReplayWindow64 {
    highest_seq: u64,
    bitmap: u64,
    initialized: bool,
    rotation_required: bool,
}

impl ReplayWindow64 {
 /// Creates an empty [`ReplayWindow64`].
    pub const fn new() -> Self {
        Self {
            highest_seq: 0,
            bitmap: 0,
            initialized: false,
            rotation_required: false,
        }
    }

 /// Returns `true` once `u64::MAX` has been observed and key rotation is mandatory.
    pub const fn needs_rotation(&self) -> bool {
        self.rotation_required
    }

 /// Resets the replay window after a fresh session key rotation.
    pub const fn reset_for_rekey(&mut self) {
        self.highest_seq = 0;
        self.bitmap = 0;
        self.initialized = false;
        self.rotation_required = false;
    }

 /// Accepts `seq` if unseen and within the 64-packet sliding window; rejects duplicates/old packets.
 /// Sequence `0` is reserved and always rejected. Observing `u64::MAX` marks rotation required.
 ///
 /// # Errors
 ///
 /// Returns [`WireError::RotationRequired`] after `u64::MAX` until rekeyed, or
 /// [`WireError::ReplayDetected`] on `0`, duplicate, or too-old sequence numbers.
    pub const fn check_and_record(&mut self, seq: u64) -> Result<(), WireError> {
        if self.rotation_required {
            return Err(WireError::RotationRequired);
        }
        if seq == 0 {
            return Err(WireError::ReplayDetected);
        }
        if !self.initialized {
            self.initialized = true;
            self.highest_seq = seq;
            self.bitmap = 1;
            if seq == u64::MAX {
                self.rotation_required = true;
            }
            return Ok(());
        }
        if seq > self.highest_seq {
            let shift = seq - self.highest_seq;
            self.bitmap = if shift >= 64 {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.highest_seq = seq;
            if seq == u64::MAX {
                self.rotation_required = true;
            }
            return Ok(());
        }
        let diff = self.highest_seq - seq;
        if diff >= 64 {
            return Err(WireError::ReplayDetected);
        }
        let bit = 1_u64 << diff;
        if (self.bitmap & bit) != 0 {
            return Err(WireError::ReplayDetected);
        }
        self.bitmap |= bit;
        Ok(())
    }
}

/// HMAC-authenticated protocol version manifest for anti-rollback verification.
#[cfg(feature = "hmac")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedProtocolManifest {
 /// Minimum accepted semantic protocol version.
    pub min_proto: ProtocolVersion,
 /// Monotonic manifest epoch.
    pub epoch: u64,
 /// HMAC-SHA256 authentication tag over `(min_proto, epoch)`.
    pub signature: [u8; 32],
}

#[cfg(feature = "hmac")]
impl SignedProtocolManifest {
 /// Signs a protocol anti-rollback manifest with `key`.
    pub fn sign(key: &[u8; 32], min_proto: ProtocolVersion, epoch: u64) -> Self {
        let msg = Self::canonical_bytes(min_proto, epoch);
        let signature = orion_crypto::hmac_sha256(key, &msg);
        Self {
            min_proto,
            epoch,
            signature,
        }
    }

 /// Verifies signature authenticity and rejects epoch or protocol-version rollbacks.
 ///
 /// # Errors
 ///
 /// Returns [`WireError::InvalidManifestSignature`] or [`WireError::AntiRollbackRejected`].
    pub fn verify_anti_rollback(
        &self,
        key: &[u8; 32],
        current_min_proto: ProtocolVersion,
        current_epoch: u64,
    ) -> Result<(), WireError> {
        let msg = Self::canonical_bytes(self.min_proto, self.epoch);
        let expected = orion_crypto::hmac_sha256(key, &msg);
        if !orion_crypto::ct_eq(&expected, &self.signature) {
            return Err(WireError::InvalidManifestSignature);
        }
        if self.epoch < current_epoch || !self.min_proto.meets_minimum(current_min_proto) {
            return Err(WireError::AntiRollbackRejected);
        }
        Ok(())
    }

    fn canonical_bytes(min_proto: ProtocolVersion, epoch: u64) -> [u8; 14] {
        let mut out = [0_u8; 14];
        out[..6].copy_from_slice(&min_proto.to_le_bytes());
        out[6..14].copy_from_slice(&epoch.to_le_bytes());
        out
    }
}
