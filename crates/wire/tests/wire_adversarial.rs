//! Adversarial, 1,000-case dual-mode property, replay, and binary corpus tests for `orion-wire`.

use std::fs;
use std::path::Path;

use orion_contracts::Priority;
use orion_contracts::test_util::{Shrinker, Xoshiro256StarStar};
use orion_wire::{
    BoundedRingQueue, FeedOutcome, FramingMode, Reassembler, ReassemblerState, ReplayWindow64,
    WireError, cobs_decode, cobs_encode, decode_varint_u32, fuzz_parse_wire,
};

#[test]
fn reassembler_1_byte_drip_vs_random_chunking_property_both_modes() {
    let mut rng = Xoshiro256StarStar::from_env_or_default(0x71fe_0001);
    for mode in [FramingMode::LengthPrefixed, FramingMode::SentinelDelimited] {
        for _ in 0..500 {
            let len = usize::try_from(rng.gen_u64_below(120)).unwrap_or(10) + 1;
            let raw: Vec<u8> = (0..len)
                .map(|idx| u8::try_from((idx % 250) + 1).unwrap_or(1))
                .collect();
            let frame = match mode {
                FramingMode::LengthPrefixed => {
                    let mut f = Vec::with_capacity(len + 1);
                    f.push(u8::try_from(len).unwrap_or(1));
                    f.extend_from_slice(&raw);
                    f
                }
                FramingMode::SentinelDelimited => {
                    let mut cobs = vec![0_u8; len + 8];
                    let n = cobs_encode(&raw, &mut cobs).expect("cobs");
                    cobs[n] = 0x00;
                    cobs.truncate(n + 1);
                    cobs
                }
            };

            let mut buf_drip = [0_u8; 256];
            let mut r_drip = Reassembler::new(mode);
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
            let mut r_chunk = Reassembler::new(mode);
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
            let assembled = got_drip.expect("assembled");
            if mode == FramingMode::SentinelDelimited {
                let mut dec = [0_u8; 256];
                let dlen = cobs_decode(&assembled, &mut dec).expect("cobs dec");
                assert_eq!(&dec[..dlen], raw.as_slice());
            } else {
                assert_eq!(assembled, raw);
            }
        }
    }

 // Exercise Shrinker on a failing slice predicate.
    let candidates = Shrinker::shrink_bytes(b"corrupt-frame-payload");
    assert!(candidates.iter().any(|cand| cand.len() < b"corrupt-frame-payload".len()));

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
    reasm.mark_corrupt();
    assert_eq!(reasm.state(), ReassemblerState::DiscardingCorrupt);
    let FeedOutcome::FrameReady { frame_len, .. } =
        reasm.feed(b"\x99\x00\x22\x33\x00", &mut small_buf).expect("recover")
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
fn replay_frozen_binary_wire_corpus_with_assertions() {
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

 // Verify seed_01_cobs decodes to [0x01, 0x00, 0x02] and seed_02_overlong triggers InvalidVarint.
    let s1 = fs::read(dir.join("seed_01_cobs.bin")).expect("seed_01");
    let mut r = Reassembler::new(FramingMode::SentinelDelimited);
    let mut buf = [0_u8; 64];
    let FeedOutcome::FrameReady { frame_len, .. } = r.feed(&s1, &mut buf).expect("s1") else {
        panic!("seed_01 must assemble");
    };
    let mut dec = [0_u8; 64];
    let n = cobs_decode(&buf[..frame_len], &mut dec).expect("cobs");
    assert_eq!(&dec[..n], &[0x01, 0x00, 0x02]);

    let s2 = fs::read(dir.join("seed_02_overlong.bin")).expect("seed_02");
    assert_eq!(decode_varint_u32(&s2), Err(WireError::InvalidVarint));
}

#[cfg(feature = "pq")]
#[test]
fn backoff_policy_bounds_delay() {
    let policy = orion_wire::BackoffPolicy::default().with_base_delay_ms(10).with_max_delay_ms(25);
    assert!(orion_wire::next_delay_ms_with_policy(10, 7, &policy) <= 25, "delay bounded by caller policy");
}
