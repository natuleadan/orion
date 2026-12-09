//! Client-side key confirmation for the hybrid handshake.

use orion_crypto::ct_eq;
use orion_pq::shake::sha3_256;

use crate::hybrid::SessionKeys;

/// Domain separator for the client confirmation tag.
pub const CLIENT_CONFIRM_DOMAIN: &[u8] = b"orion/hybrid/v2/client-confirm/";

/// Derives the client's confirmation tag from both directional keys.
#[must_use]
pub fn client_confirm_tag(keys: &SessionKeys, transcript: &[u8; 32]) -> [u8; 32] {
    let mut input = [0_u8; 32 + 32 + 32 + 32];
    input[..CLIENT_CONFIRM_DOMAIN.len()].copy_from_slice(CLIENT_CONFIRM_DOMAIN);
    let at = CLIENT_CONFIRM_DOMAIN.len();
    input[at..at + 32].copy_from_slice(&keys.client_to_server);
    input[at + 32..at + 64].copy_from_slice(&keys.server_to_client);
    input[at + 64..at + 96].copy_from_slice(transcript);
    sha3_256(&input[..at + 96])
}

/// Client confirmation message closing the three-message handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientConfirm {
    /// Constant-time tag over the directional keys and transcript.
    pub tag: [u8; 32],
}

/// Builds the client confirmation message.
#[must_use]
pub fn client_confirm_message(keys: &SessionKeys, transcript: &[u8; 32]) -> ClientConfirm {
    ClientConfirm {
        tag: client_confirm_tag(keys, transcript),
    }
}

/// Verifies a client confirmation message in constant time.
#[must_use]
pub fn verify_client_confirm_message(
    keys: &SessionKeys,
    transcript: &[u8; 32],
    message: &ClientConfirm,
) -> bool {
    verify_client_confirm(keys, transcript, &message.tag)
}

/// Verifies a client confirmation tag in constant time.
#[must_use]
pub fn verify_client_confirm(keys: &SessionKeys, transcript: &[u8; 32], tag: &[u8; 32]) -> bool {
    ct_eq(&client_confirm_tag(keys, transcript), tag)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> SessionKeys {
        SessionKeys {
            client_to_server: [7_u8; 32],
            server_to_client: [9_u8; 32],
        }
    }

    #[test]
    fn client_confirmation_is_binding() {
        let transcript = [3_u8; 32];
        let tag = client_confirm_tag(&keys(), &transcript);
        assert!(verify_client_confirm(&keys(), &transcript, &tag), "valid tag");
        assert!(!verify_client_confirm(&keys(), &[4_u8; 32], &tag), "transcript binding");

        let mut forged = tag;
        forged[0] ^= 1;
        assert!(!verify_client_confirm(&keys(), &transcript, &forged), "modified tag");
    }
}
