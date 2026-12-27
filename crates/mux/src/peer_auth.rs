//! Unix socket peer authorization by UID or GID.

use orion_contracts::{DomainError, ErrorKind, PeerCredentials};

/// Allowlist for Unix socket peers, matched by UID or GID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdsPeerPolicy {
    allowed_uids: Vec<u32>,
    allowed_gids: Vec<u32>,
}

impl UdsPeerPolicy {
    /// Creates a policy from explicit UID and GID allowlists.
    #[must_use]
    pub fn new(
        uids: impl IntoIterator<Item = u32>,
        gids: impl IntoIterator<Item = u32>,
    ) -> Self {
        Self {
            allowed_uids: uids.into_iter().collect(),
            allowed_gids: gids.into_iter().collect(),
        }
    }

    /// Authorizes a peer whose UID or GID is allowlisted.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`Unauthorized`) when neither identifier matches.
    pub fn authorize(&self, peer: &PeerCredentials) -> Result<(), DomainError> {
        if self.allowed_uids.contains(&peer.uid) || self.allowed_gids.contains(&peer.gid) {
            Ok(())
        } else {
            Err(DomainError::new(
                ErrorKind::Unauthorized,
                "UDS_PEER_DENIED",
                "unix peer is not allowlisted",
            ))
        }
    }
}

/// Safe Unix Domain Socket peer credential extractor (`SO_PEERCRED` / `LOCAL_PEERCRED`).
///
/// # Errors
///
/// Returns [`DomainError`] (`Unauthorized`) if peer credentials cannot be retrieved.
#[cfg(all(unix, feature = "uds"))]
pub fn extract_unix_peer_credentials(
    stream: &tokio::net::UnixStream,
) -> Result<PeerCredentials, DomainError> {
    let cred = stream.peer_cred().map_err(|_e| {
        DomainError::new(
            ErrorKind::Unauthorized,
            "FACADE_PEER_CRED_FAILED",
            "unable to read unix peer credentials",
        )
    })?;
    Ok(PeerCredentials {
        uid: cred.uid(),
        gid: cred.gid(),
        pid: cred.pid(),
    })
}

#[cfg(test)]
mod tests {
    use orion_contracts::PeerCredentials;

    use super::UdsPeerPolicy;

    #[test]
    fn uid_and_gid_allowlists_authorize_or_deny() {
        let policy = UdsPeerPolicy::new([1000], [2000]);
        let allowed_by_uid = PeerCredentials {
            uid: 1000,
            gid: 3000,
            pid: Some(10),
        };
        let gid_match = PeerCredentials {
            uid: 4000,
            gid: 2000,
            pid: Some(11),
        };
        let denied = PeerCredentials {
            uid: 4000,
            gid: 3000,
            pid: Some(12),
        };
        assert!(policy.authorize(&allowed_by_uid).is_ok());
        assert!(policy.authorize(&gid_match).is_ok());
        assert_eq!(
            policy.authorize(&denied).unwrap_err().code(),
            "UDS_PEER_DENIED"
        );
    }
}
