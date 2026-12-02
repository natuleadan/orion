//! Compile-time proof that the portable counter wrapper can cross threads.

use orion_contracts::PortableAtomicU64;

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<PortableAtomicU64>();
};

#[test]
fn portable_counter_is_thread_safe() {
    let _counter = PortableAtomicU64::new(0);
}
