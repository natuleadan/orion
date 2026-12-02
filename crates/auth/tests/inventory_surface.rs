//! Public surface required by the crate inventory.

use orion_auth::PeerCredentials;

#[test]
fn peer_credentials_is_reexported() {
    fn assert_type<T>() {}
    assert_type::<PeerCredentials>();
}
