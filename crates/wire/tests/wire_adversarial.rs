//! Adversarial, random-chunking property, replay 64b, and corpus replay tests for `orion-wire`.

use std::fs;
use std::path::Path;

use orion_contracts::Priority;
use orion_contracts::test_util::Xoshiro256StarStar;
use orion_wire::{
    BoundedRingQueue, FeedOutcome, FramingMode, Reassembler, ReplayWindow64, WireError,
    fuzz_parse_wire,
};

#[test]
fn reassembler_1_byte_drip_vs_random_chunking_property_and_overflow_recovery() {
    let mut rng = Xoshiro256StarStar::from_env_or_default(0x71fe_0001);
    for _ in 0..200 {
        let len = usize::try_from(rng.gen_u64_below(120)).unwrap_or(10) + 1;
        let mut frame = Vec::with_capacity(len + 2);
        frame.push(u8::try_from(len).unwrap_or(1));
        for idx in 0..len {
            frame.push(u8::try_from((idx % 250) + 1).unwrap_or(1));
        }

        let mut buf_drip = [0_u8; 256];
        let mut r_drip = Reassembler::new(FramingMode::LengthPrefixed);
        let mut got_drip = None;
        for &b in &frame {
            if let FeedOutcome::FrameReady { frame_len, .. } =
                r_drip.feed(&[b], &mut buf_drip).expect("drip")
            {
                got_drip = Some(buf_drip[..frame_len].to_vec());
                r_drip.release();
            }
        }

        let mut buf_chunk = [0_u8; 256];
        let mut r_chunk = Reassembler::new(FramingMode::LengthPrefixed);
        let chunk_sz = usize::try_from(rng.gen_u64_below(16)).unwrap_or(1) + 1;
        let mut got_chunk = None;
        for ch in frame.chunks(chunk_sz) {
            if let FeedOutcome::FrameReady { frame_len, .. } =
                r_chunk.feed(ch, &mut buf_chunk).expect("chunk")
            {
                got_chunk = Some(buf_chunk[..frame_len].to_vec());
                r_chunk.release();
            }
        }
        assert_eq!(got_drip, got_chunk);
        assert_eq!(got_drip.expect("assembled"), frame[1..]);
    }

    // 8 KiB frame into 512 B buffer emits FrameTooLarge once, discards, and recovers on next frame.
    let mut small_buf = [0_u8; 512];
    let mut reasm = Reassembler::new(FramingMode::SentinelDelimited);
    let mut huge = vec![0x11_u8; 8192];
    huge.push(0x00);
    let mut errs = 0_usize;
    for chunk in huge.chunks(64) {
        if let Err(WireError::FrameTooLarge) = reasm.feed(chunk, &mut small_buf) {
            errs += 1;
        }
    }
    assert_eq!(errs, 1, "FrameTooLarge must emit only once per overflow");
    let FeedOutcome::FrameReady { frame_len, .. } =
        reasm.feed(b"\x22\x33\x00", &mut small_buf).expect("recover")
    else {
        panic!("expected recovered frame");
    };
    assert_eq!(&small_buf[..frame_len], b"\x22\x33");
}

#[test]
fn replay_window_64_and_emergency_queue_preemption() {
    let mut win = ReplayWindow64::new();
    win.check_and_record(100).expect("100");
    assert_eq!(win.check_and_record(100), Err(WireError::ReplayDetected));
    win.check_and_record(50).expect("within 64");
    assert_eq!(win.check_and_record(50), Err(WireError::ReplayDetected));
    assert_eq!(win.check_and_record(10), Err(WireError::ReplayDetected));

    let mut q = BoundedRingQueue::new(2);
    q.push(Priority::Bulk, "b1").expect("b1");
    q.push(Priority::Normal, "n1").expect("n1");
    q.push(Priority::Emergency, "e1").expect("evict bulk");
    assert_eq!(q.pop(), Some((Priority::Emergency, "e1")));
}

#[test]
fn replay_frozen_wire_corpus_without_panics() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/reassembler");
    let mut count = 0_usize;
    for entry in fs::read_dir(&dir).expect("corpus/reassembler").flatten() {
        if entry.path().is_file() {
            let bytes = fs::read(entry.path()).expect("seed");
            fuzz_parse_wire(&bytes);
            count += 1;
        }
    }
    assert!(count >= 4, "corpus/reassembler must have at least 4 seeds");
}
