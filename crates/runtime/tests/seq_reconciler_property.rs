//! Deterministic property test for the bounded `SeqReconciler` reordering window.

use orion_contracts::test_util::Xoshiro256StarStar;
use orion_runtime::channels::{MAX_WINDOW, SeqReconciler};

#[test]
fn property_reorder_window_is_bounded_and_never_panics() {
    let mut rng = Xoshiro256StarStar::from_env_or_default(0x9084_0001);
    for _ in 0..1_000_u64 {
        let mut reconciler = SeqReconciler::with_window(rng.gen_u64_below(MAX_WINDOW + 8));
        for _ in 0..128_u64 {
            let seq = rng.gen_u64_below(1_024);
            let _ = reconciler.accept(seq);
            assert!(reconciler.pending_len() <= usize::try_from(MAX_WINDOW).unwrap_or(usize::MAX));
        }
    }
    // Deterministic burst: an uncapped window buffers every descending frame.
    let cap = usize::try_from(MAX_WINDOW).unwrap_or(usize::MAX);
    let mut burst = SeqReconciler::with_window(MAX_WINDOW + 8);
    for seq in (2..=(MAX_WINDOW + 8)).rev() {
        let _ = burst.accept(seq);
        assert!(burst.pending_len() <= cap);
    }

    let mut edge = SeqReconciler::new();
    assert!(edge.accept(u64::MAX - 1));
    let mut edge = edge.with_reorder_window(64);
    // The u64::MAX edge is accepted, never a panic or a false rejection.
    assert!(edge.accept(u64::MAX));
    assert!(edge.pending_len() <= cap);
}

#[test]
fn reconciler_max_window_is_caller_supplied() {
    let mut rec = orion_runtime::SeqReconciler::new().with_max_window(2).with_reorder_window(100);
    assert!(rec.accept(1), "base sequence accepted");
    assert!(!rec.accept(4), "gap of three exceeds caller window of two");
    let mut wide = orion_runtime::SeqReconciler::new().with_max_window(64).with_reorder_window(100);
    assert!(wide.accept(1), "base sequence accepted under wide window");
    assert!(wide.accept(4), "same gap accepted under raised caller window");
}
