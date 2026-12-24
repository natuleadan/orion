//! Session store tests: anti-fixation, byte budget, exact clock expiry.

use core::cell::Cell;

use orion_contracts::MonotonicClockPort;

use alloc::string::String;

use super::{VolatileSessionStore, SerializedSessionError, SessionRecord};
use crate::error::AccessFailure;

/// Deterministic millisecond clock for boundary assertions.
#[derive(Debug)]
struct ControlledClock {
    ms: Cell<u64>,
}

impl ControlledClock {
    /// Creates a clock reading `ms` milliseconds.
    const fn new(ms: u64) -> Self {
        Self { ms: Cell::new(ms) }
    }

    /// Advances the clock to an exact millisecond reading.
    fn set(&self, ms: u64) {
        self.ms.set(ms);
    }
}

impl MonotonicClockPort for ControlledClock {
    fn now_ms(&self) -> u64 {
        self.ms.get()
    }
}

/// A rotated-away identifier must not be serialized or restored.
#[test]
fn rotation_is_not_reintroduced() {
    let mut store = VolatileSessionStore::new(10, 100);
    let clock = ControlledClock::new(1_000);
    store.create("fixed-id", "alice", 1).expect("create");
    store.rotate("fixed-id", "new-id", 1).expect("rotate");

    assert_eq!(
        store.serialized_session("fixed-id", &clock),
        Err(SerializedSessionError::UnknownSession)
    );
    let bytes = store.serialized_session("new-id", &clock).expect("serialize");
    let contains = |needle: &[u8]| bytes.windows(needle.len()).any(|window| window == needle);
    assert!(contains(b"new-id"), "snapshot must carry the current id");
    assert!(!contains(b"fixed-id"), "rotated-away id must not reappear");
    assert_eq!(
        store.serialized_session("fixed-id", &clock),
        Err(SerializedSessionError::UnknownSession)
    );
}

/// The serialized byte budget is inclusive at its exact limit.
#[test]
fn serialized_byte_bound() {
    let subject = "b".repeat(64);
    let clock = ControlledClock::new(0);

    let mut sized = VolatileSessionStore::new(10, 100);
    sized.create("s", &subject, 0).expect("create sized");
    let bytes = sized.serialized_session("s", &clock).expect("serialize sized");
    let limit = bytes.len();

    let mut tight = VolatileSessionStore::new(10, 100).with_max_serialized_bytes(limit - 1);
    tight.create("s", &subject, 0).expect("create tight");
    assert_eq!(
        tight.serialized_session("s", &clock),
        Err(SerializedSessionError::TooLarge {
            bytes: limit,
            limit: limit - 1,
        })
    );

    let mut exact = VolatileSessionStore::new(10, 100).with_max_serialized_bytes(limit);
    exact.create("s", &subject, 0).expect("create exact");
    assert!(exact.serialized_session("s", &clock).is_ok());
}

/// Expiration is decided at the exact millisecond, not by truncated seconds.
#[test]
fn expires_at_exact_clock_boundary() {
    let clock = ControlledClock::new(0);
    let mut store = VolatileSessionStore::new(1, 100);
    store.create("s", "bob", 100).expect("create");

    let expiry_ms = 101_000;
    clock.set(expiry_ms - 1);
    assert!(store.serialized_session("s", &clock).is_ok());

    clock.set(expiry_ms);
    assert_eq!(
        store.serialized_session("s", &clock),
        Err(SerializedSessionError::Expired {
            now_ms: expiry_ms,
            expires_at_ms: expiry_ms,
        })
    );
}

#[test]
fn session_record_kv_codec_roundtrips_and_rejects_malformed() {
    let record = SessionRecord {
        subject: String::from("carol"),
        abs_expires_at: 4_000_000_000,
        idle_expires_at: 3_999_999_999,
    };
    let bytes = record.encode_kv().expect("encodes");
    assert_eq!(bytes.len(), 4 + 5 + 16);
    assert_eq!(SessionRecord::decode_kv(&bytes).expect("decodes"), record);

    // Truncated, trailing-garbage, and empty inputs reject.
    assert_eq!(SessionRecord::decode_kv(&bytes[..10]), Err(AccessFailure::InvalidInput));
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(SessionRecord::decode_kv(&trailing), Err(AccessFailure::InvalidInput));
    assert_eq!(SessionRecord::decode_kv(&[]), Err(AccessFailure::InvalidInput));

    // Non-UTF-8 subject rejects.
    let mut bad_utf8 = bytes;
    bad_utf8[4] = 0xff;
    assert_eq!(SessionRecord::decode_kv(&bad_utf8), Err(AccessFailure::InvalidInput));

    // Empty subject roundtrips faithfully (store policy judges it).
    let empty = SessionRecord { subject: String::new(), abs_expires_at: 1, idle_expires_at: 2 };
    let encoded = empty.encode_kv().expect("encodes empty subject");
    assert_eq!(SessionRecord::decode_kv(&encoded).expect("decodes"), empty);
}

#[test]
fn serialized_session_error_implements_core_error_unconditionally() {
    fn assert_core_error<T: core::error::Error>() {}
    assert_core_error::<SerializedSessionError>();
}


/// `SessionVaultPort::get` honors idle/absolute expiry and
/// `list_by_subject` only returns the subject's live ids.
#[test]
fn vault_get_honors_expiry_and_list_filters_by_subject() {
    use crate::session_store::SessionVaultPort;
    let mut store = VolatileSessionStore::new(10, 100);
    SessionVaultPort::save(&mut store, "s-alice-1", "alice", 1_000).expect("save a1");
    SessionVaultPort::save(&mut store, "s-alice-2", "alice", 1_000).expect("save a2");
    SessionVaultPort::save(&mut store, "s-bob-1", "bob", 1_000).expect("save b1");

    let got = SessionVaultPort::get(&mut store, "s-alice-1", 1_005).expect("live get");
    assert_eq!(got.subject, "alice");
    assert!(SessionVaultPort::get(&mut store, "missing", 1_005).is_none());

    let alice = SessionVaultPort::list_by_subject(&mut store, "alice", 1_005);
    assert_eq!(alice.len(), 2, "both alice sessions listed: {alice:?}");
    assert!(alice.iter().all(|id| id.starts_with("s-alice")));

    // Idle expiry boundary: at now == idle_expires_at the record is gone.
    assert!(SessionVaultPort::get(&mut store, "s-alice-1", 1_010).is_none(), "idle-expired at boundary");
    let alice_after = SessionVaultPort::list_by_subject(&mut store, "alice", 1_010);
    assert!(alice_after.is_empty(), "expired ids filtered from list: {alice_after:?}");

    // Default impls on a read-less store shape stay honest (covered by
    // the trait defaults; Volatile overrides both).
    let bob = SessionVaultPort::list_by_subject(&mut store, "bob", 1_005);
    assert_eq!(bob.len(), 1);
    assert_eq!(bob[0], "s-bob-1");
}
