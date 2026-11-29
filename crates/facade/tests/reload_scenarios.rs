//! Atomic reload, validation and signal-loop scenarios.

use std::time::Duration;

use orion_contracts::{CancellationToken, DomainError, ErrorKind};
use orion_facade::{
    ReloadOutcome, ReloadSource, Reloadable, fn_source, invalid_reload, run_reload_loop,
};

fn run<F>(f: F)
where
    F: std::future::Future<Output = ()>,
{
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current-thread runtime")
        .block_on(f);
}

#[test]
fn rejected_candidate_does_not_replace_live_value() {
    let value = Reloadable::new(String::from("live"), 0);
    let err = value
        .apply_at(1_000, |current| {
            assert_eq!(current, "live");
            Err(invalid_reload())
        })
        .expect_err("rejected");
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    assert_eq!(value.get(), "live");
}

#[test]
fn validated_candidate_is_published_atomically() {
    let value = Reloadable::new(1_u64, 0);
    let outcome = value
        .apply_at(1_000, |current| Ok(current.saturating_add(1)))
        .expect("applied");
    assert_eq!(outcome, ReloadOutcome::Applied);
    assert_eq!(value.get(), 2);
}

#[test]
fn burst_is_coalesced_until_interval_elapses() {
    let value = Reloadable::new(0_u64, 1_000);
    assert_eq!(
        value.apply_at(1_000, |_| Ok(5)).expect("first"),
        ReloadOutcome::Applied
    );
    assert_eq!(
        value.apply_at(1_500, |_| Ok(9)).expect("coalesced"),
        ReloadOutcome::Coalesced
    );
    assert_eq!(value.get(), 5);
    assert_eq!(
        value.apply_at(2_100, |_| Ok(9)).expect("third"),
        ReloadOutcome::Applied
    );
    assert_eq!(value.get(), 9);
}

#[test]
fn borrow_view_observes_current_snapshot() {
    let value = Reloadable::new(String::from("a"), 0);
    value.apply_at(1, |_| Ok(String::from("b"))).expect("applied");
    value.with(|v| assert_eq!(v, "b"));
}

#[test]
fn clone_shares_the_same_live_value() {
    let value = Reloadable::new(1_u64, 0);
    let other = value.clone();
    value.apply_at(1, |_| Ok(42)).expect("applied");
    assert_eq!(other.get(), 42);
}

#[test]
fn clones_share_the_coalescing_window() {
    let value = Reloadable::new(0_u64, 1_000);
    let other = value.clone();
    assert_eq!(
        value.apply_at(1_000, |_| Ok(1)).expect("first"),
        ReloadOutcome::Applied
    );
    assert_eq!(
        other.apply_at(1_500, |_| Ok(2)).expect("coalesced"),
        ReloadOutcome::Coalesced
    );
    assert_eq!(value.get(), 1);
}

#[test]
fn concurrent_readers_never_observe_torn_state() {
    let value = Reloadable::new((0_u64, 0_u64), 0);
    let readers: Vec<_> = (0..4)
        .map(|_| {
            let snapshot = value.clone();
            std::thread::spawn(move || {
                for _ in 0..500 {
                    let (a, b) = snapshot.get();
                    assert_eq!(a, b, "torn reload snapshot");
                }
            })
        })
        .collect();
    for step in 1..=200_u64 {
        value
            .apply_at(step, |_| Ok((step, step)))
            .expect("applied");
    }
    for reader in readers {
        reader.join().expect("reader thread");
    }
}

#[test]
fn closure_source_loads_candidates() {
    let mut source = fn_source(|| Ok::<u64, DomainError>(7));
    assert_eq!(source.load().expect("loaded"), 7);
}

#[test]
fn reload_loop_exits_on_precancelled_token() {
    run(async {
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let target = Reloadable::new(0_u64, 0);
        let source = fn_source(|| Ok::<u64, DomainError>(1));
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            run_reload_loop(target, source, cancellation),
        )
        .await
        .expect("loop exited");
        assert!(result.is_ok());
    });
}

#[test]
fn signal_receiver_can_be_constructed() {
    run(async {
        let _receiver = orion_facade::SignalReceiver::new();
    });
}
