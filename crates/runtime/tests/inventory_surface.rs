//! Public surface required by the crate inventory.

use orion_runtime::PortableAtomicU64;

#[test]
fn portable_atomic_u64_is_reexported() {
    fn assert_type<T>() {}
    assert_type::<PortableAtomicU64>();
}
