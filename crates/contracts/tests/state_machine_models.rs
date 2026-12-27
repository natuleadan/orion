//! Exhaustive short-sequence contract checks for `InlineVec` and `CancellationToken`.

use core::pin::pin;
use core::task::{Context, Poll, Waker};

use orion_contracts::{CancellationToken, InlineVec};

#[derive(Clone, Copy)]
enum VecOp {
    Push,
    Pop,
    Clear,
}

const VEC_OPS: [VecOp; 3] = [VecOp::Push, VecOp::Pop, VecOp::Clear];

#[test]
fn exhaustive_short_sequences_preserve_inline_vec_contract() {
    // 3^5 = 243 sequences against a plain Vec<u16> reference model.
    let mut seq = [0_usize; 5];
    loop {
        let mut actual: InlineVec<u16, 3> = InlineVec::new();
        let mut model: Vec<u16> = Vec::new();
        let mut ever_spilled = false;

        for (step, &op_idx) in seq.iter().enumerate() {
            let val = u16::try_from(step).unwrap_or(u16::MAX);
            match VEC_OPS[op_idx] {
                VecOp::Push => {
                    actual.push(val);
                    model.push(val);
                    if model.len() > 3 {
                        ever_spilled = true;
                    }
                }
                VecOp::Pop => {
                    assert_eq!(actual.pop(), model.pop());
                }
                VecOp::Clear => {
                    actual.clear();
                    model.clear();
                }
            }
            assert_eq!(actual.as_slice(), model.as_slice());
            assert_eq!(actual.len(), model.len());
            assert_eq!(actual.is_empty(), model.is_empty());
            assert_eq!(actual.is_spilled(), ever_spilled);
        }

        let mut pos = seq.len();
        while pos > 0 {
            pos -= 1;
            seq[pos] += 1;
            if seq[pos] < VEC_OPS.len() {
                break;
            }
            seq[pos] = 0;
            if pos == 0 {
                return;
            }
        }
    }
}

#[derive(Clone, Copy)]
enum CancelOp {
    PollChild,
    CancelParent,
    CancelChild,
    CheckIsolatedSibling,
}

const CANCEL_OPS: [CancelOp; 4] = [
    CancelOp::PollChild,
    CancelOp::CancelParent,
    CancelOp::CancelChild,
    CancelOp::CheckIsolatedSibling,
];

#[test]
fn exhaustive_short_sequences_preserve_cancellation_hierarchy_and_wait() {
    // 4^4 = 256 sequences verifying parent->child propagation, sibling isolation,
    // and immediate readiness of wait() once cancelled.
    let mut seq = [0_usize; 4];
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);

    loop {
        let parent = CancellationToken::new();
        let child = parent.child();
        let sibling = parent.child();
        let mut parent_cancelled = false;
        let mut child_cancelled = false;

        for &op_idx in &seq {
            match CANCEL_OPS[op_idx] {
                CancelOp::PollChild => {
                    let mut wait = pin!(child.wait());
                    let polled = wait.as_mut().poll(&mut cx);
                    if parent_cancelled || child_cancelled {
                        assert!(matches!(polled, Poll::Ready(())));
                    } else {
                        assert!(matches!(polled, Poll::Pending));
                    }
                }
                CancelOp::CancelParent => {
                    parent.cancel();
                    parent_cancelled = true;
                }
                CancelOp::CancelChild => {
                    child.cancel();
                    child_cancelled = true;
                }
                CancelOp::CheckIsolatedSibling => {
                    assert_eq!(sibling.is_cancelled(), parent_cancelled);
                }
            }
            assert_eq!(parent.is_cancelled(), parent_cancelled);
            assert_eq!(child.is_cancelled(), parent_cancelled || child_cancelled);
            assert_eq!(sibling.is_cancelled(), parent_cancelled);
        }

        let mut pos = seq.len();
        while pos > 0 {
            pos -= 1;
            seq[pos] += 1;
            if seq[pos] < CANCEL_OPS.len() {
                break;
            }
            seq[pos] = 0;
            if pos == 0 {
                return;
            }
        }
    }
}
