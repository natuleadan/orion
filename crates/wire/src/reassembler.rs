//! Zero-heap O(n) 6-state [`Reassembler`] and `alloc` [`BoundedRingQueue`].

#[cfg(feature = "alloc")]
use alloc::collections::VecDeque;

#[cfg(feature = "alloc")]
use orion_contracts::{MonotonicClockPort, Priority};

use crate::codec::{decode_varint_u32, validate_tlv_utf8_string};
use crate::error::WireError;

/// Framing mode for [`Reassembler`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "closed 2-mode wire framing")]
pub enum FramingMode {
 /// `0x00`-sentinel delimited mode (e.g. COBS).
    SentinelDelimited,
 /// Canonical LEB128 `u32` length-prefixed mode.
    LengthPrefixed,
}

/// 6-state O(n) automaton state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "canonical 6-state reassembler automaton")]
pub enum ReassemblerState {
 /// Idle awaiting first frame byte.
    Idle,
 /// Accumulating LEB128 length prefix (up to 5 bytes).
    AccumulatingPrefix,
 /// Accumulating frame body bytes.
    AccumulatingBody,
 /// Complete frame ready in caller buffer until `release`.
    FrameReady,
 /// Overflowing frame: discarding remaining bytes until delimiter/length finishes.
    DiscardingOverflow,
 /// Corrupt prefix/body: discarding until next delimiter.
    DiscardingCorrupt,
}

/// Outcome of feeding a chunk into [`Reassembler::feed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "closed feed step outcome")]
pub enum FeedOutcome {
 /// Need more bytes; `consumed` bytes were processed.
    NeedMore {
 /// Bytes consumed from `input`.
        consumed: usize,
    },
 /// Complete frame ready at `buf[0..frame_len]`; call `release` before feeding again.
    FrameReady {
 /// Length of the assembled frame in caller's buffer.
        frame_len: usize,
 /// Bytes consumed from `input`.
        consumed: usize,
    },
}

/// Zero-heap O(n) 6-state stream frame reassembler operating on a caller-owned slice.
#[derive(Debug, Clone, Copy)]
pub struct Reassembler {
    mode: FramingMode,
    state: ReassemblerState,
    written: usize,
    expected: usize,
    prefix_buf: [u8; 5],
    prefix_len: usize,
    overflow_emitted: bool,
}

impl Reassembler {
 /// Creates a new [`Reassembler`] in [`FramingMode`].
    pub const fn new(mode: FramingMode) -> Self {
        Self {
            mode,
            state: ReassemblerState::Idle,
            written: 0,
            expected: 0,
            prefix_buf: [0_u8; 5],
            prefix_len: 0,
            overflow_emitted: false,
        }
    }

 /// Returns current [`ReassemblerState`].
    pub const fn state(&self) -> ReassemblerState {
        self.state
    }

 /// Marks the active sentinel-delimited frame as corrupt so bytes are discarded until the next `0x00`.
    pub const fn mark_corrupt(&mut self) {
        self.state = ReassemblerState::DiscardingCorrupt;
        self.written = 0;
    }

 /// Releases a `FrameReady` frame so subsequent chunks can be fed.
    pub const fn release(&mut self) {
        if matches!(self.state, ReassemblerState::FrameReady) {
            self.state = ReassemblerState::Idle;
            self.written = 0;
            self.expected = 0;
            self.prefix_len = 0;
            self.overflow_emitted = false;
        }
    }

 /// Feeds `input` bytes into caller-owned `buf`, advancing in O(n) without rescanning.
 ///
 /// # Errors
 ///
 /// Returns [`WireError::FrameTooLarge`] (once per overflow) or [`WireError::InvalidVarint`].
    pub fn feed(&mut self, input: &[u8], buf: &mut [u8]) -> Result<FeedOutcome, WireError> {
        if self.state == ReassemblerState::FrameReady {
            return Ok(FeedOutcome::FrameReady {
                frame_len: self.written,
                consumed: 0,
            });
        }
        match self.mode {
            FramingMode::SentinelDelimited => self.feed_sentinel(input, buf),
            FramingMode::LengthPrefixed => self.feed_prefixed(input, buf),
        }
    }

    fn feed_sentinel(&mut self, input: &[u8], buf: &mut [u8]) -> Result<FeedOutcome, WireError> {
        let mut idx = 0_usize;
        while idx < input.len() {
            let b = input[idx];
            idx += 1;
            match self.state {
                ReassemblerState::Idle => {
                    if b == 0 {
                        continue;
                    }
                    if buf.is_empty() {
                        self.state = ReassemblerState::DiscardingOverflow;
                        if !self.overflow_emitted {
                            self.overflow_emitted = true;
                            return Err(WireError::FrameTooLarge);
                        }
                        continue;
                    }
                    buf[0] = b;
                    self.written = 1;
                    self.state = ReassemblerState::AccumulatingBody;
                }
                ReassemblerState::AccumulatingBody => {
                    if b == 0 {
                        self.state = ReassemblerState::FrameReady;
                        return Ok(FeedOutcome::FrameReady {
                            frame_len: self.written,
                            consumed: idx,
                        });
                    }
                    if self.written >= buf.len() {
                        self.state = ReassemblerState::DiscardingOverflow;
                        self.written = 0;
                        if !self.overflow_emitted {
                            self.overflow_emitted = true;
                            return Err(WireError::FrameTooLarge);
                        }
                        continue;
                    }
                    buf[self.written] = b;
                    self.written += 1;
                }
                ReassemblerState::DiscardingOverflow | ReassemblerState::DiscardingCorrupt => {
                    if b == 0 {
                        self.state = ReassemblerState::Idle;
                        self.written = 0;
                        self.overflow_emitted = false;
                    }
                }
                ReassemblerState::FrameReady => {
                    return Ok(FeedOutcome::FrameReady {
                        frame_len: self.written,
                        consumed: idx - 1,
                    });
                }
                ReassemblerState::AccumulatingPrefix => {
                    self.state = ReassemblerState::Idle;
                }
            }
        }
        Ok(FeedOutcome::NeedMore { consumed: idx })
    }

    fn feed_prefixed(&mut self, input: &[u8], buf: &mut [u8]) -> Result<FeedOutcome, WireError> {
        let mut idx = 0_usize;
        while idx < input.len() {
            match self.state {
                ReassemblerState::Idle => {
                    self.prefix_len = 0;
                    self.written = 0;
                    self.expected = 0;
                    self.overflow_emitted = false;
                    self.state = ReassemblerState::AccumulatingPrefix;
                }
                ReassemblerState::AccumulatingPrefix => {
                    let b = input[idx];
                    idx += 1;
                    if self.prefix_len >= 5 {
                        self.state = ReassemblerState::DiscardingCorrupt;
                        return Err(WireError::InvalidVarint);
                    }
                    self.prefix_buf[self.prefix_len] = b;
                    self.prefix_len += 1;
                    if b < 0x80 {
                        let (len_u32, _) = decode_varint_u32(&self.prefix_buf[..self.prefix_len])
                            .inspect_err(|_e| {
                                self.state = ReassemblerState::DiscardingCorrupt;
                                self.prefix_len = 0;
                            })?;
                        let len_u64 = u64::from(len_u32);
                        let cap_u64 = u64::try_from(buf.len()).unwrap_or(u64::MAX);
                        if len_u64 == 0 {
                            self.state = ReassemblerState::Idle;
                            return Err(WireError::EmptyFrame);
                        }
                        if len_u64 > cap_u64 {
                            self.expected = usize::try_from(len_u64).unwrap_or(usize::MAX);
                            self.written = 0;
                            self.state = ReassemblerState::DiscardingOverflow;
                            return Err(WireError::FrameTooLarge);
                        }
                        let len = usize::try_from(len_u64).unwrap_or(usize::MAX);
                        self.expected = len;
                        self.written = 0;
                        self.state = ReassemblerState::AccumulatingBody;
                    }
                }
                ReassemblerState::AccumulatingBody => {
                    let need = self.expected - self.written;
                    let take = need.min(input.len() - idx);
                    buf[self.written..self.written + take]
                        .copy_from_slice(&input[idx..idx + take]);
                    self.written += take;
                    idx += take;
                    if self.written == self.expected {
                        self.state = ReassemblerState::FrameReady;
                        return Ok(FeedOutcome::FrameReady {
                            frame_len: self.written,
                            consumed: idx,
                        });
                    }
                }
                ReassemblerState::DiscardingOverflow => {
                    let need = self.expected - self.written;
                    let skip = need.min(input.len() - idx);
                    self.written += skip;
                    idx += skip;
                    if self.written == self.expected {
                        self.state = ReassemblerState::Idle;
                        self.written = 0;
                        self.expected = 0;
                        self.overflow_emitted = false;
                    }
                }
                ReassemblerState::DiscardingCorrupt => {
                    idx = input.len();
                    self.state = ReassemblerState::Idle;
                }
                ReassemblerState::FrameReady => {
                    return Ok(FeedOutcome::FrameReady {
                        frame_len: self.written,
                        consumed: idx,
                    });
                }
            }
        }
        Ok(FeedOutcome::NeedMore { consumed: idx })
    }
}

/// Overflow policy for non-emergency items in [`BoundedRingQueue`].
#[cfg(feature = "alloc")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[expect(clippy::exhaustive_enums, reason = "binary queue overflow policy")]
pub enum QueueOverflowPolicy {
 /// Reject new non-emergency items when full.
    #[default]
    RejectNew,
 /// Evict oldest non-emergency item when full.
    DropOldest,
}

#[cfg(feature = "alloc")]
#[derive(Debug, Clone)]
struct QueueEntry<T> {
    priority: Priority,
    item: T,
    sent_ms: u64,
    deadline_ms: u64,
}

/// Bounded priority ring queue under `alloc` supporting `Priority::Emergency` preemption and `stale-drop`.
#[cfg(feature = "alloc")]
#[derive(Debug, Clone)]
pub struct BoundedRingQueue<T> {
    capacity: usize,
    policy: QueueOverflowPolicy,
    items: VecDeque<QueueEntry<T>>,
}

#[cfg(feature = "alloc")]
impl<T> BoundedRingQueue<T> {
 /// Creates a [`BoundedRingQueue`] with strict capacity `capacity` and [`QueueOverflowPolicy::RejectNew`].
    pub const fn new(capacity: usize) -> Self {
        Self::with_policy(capacity, QueueOverflowPolicy::RejectNew)
    }

 /// Creates a [`BoundedRingQueue`] with explicit [`QueueOverflowPolicy`].
    pub const fn with_policy(capacity: usize, policy: QueueOverflowPolicy) -> Self {
        Self {
            capacity,
            policy,
            items: VecDeque::new(),
        }
    }

 /// Pushes `(priority, item)` without deadline.
 ///
 /// # Errors
 ///
 /// Returns [`WireError::FrameTooLarge`] if capacity is zero or saturated under `RejectNew`.
    pub fn push(&mut self, priority: Priority, item: T) -> Result<(), WireError> {
        self.push_with_deadline(priority, item, 0, 0)
    }

 /// Pushes `(priority, item)` with `(sent_ms, deadline_ms)` for `stale-drop` eviction.
 ///
 /// `Priority::Emergency` items maintain FIFO order among themselves and preempt the oldest
 /// lower-priority item when full.
 ///
 /// # Errors
 ///
 /// Returns [`WireError::FrameTooLarge`] if capacity is zero or cannot evict under `RejectNew`.
    pub fn push_with_deadline(
        &mut self,
        priority: Priority,
        item: T,
        sent_ms: u64,
        deadline_ms: u64,
    ) -> Result<(), WireError> {
        if self.capacity == 0 {
            return Err(WireError::FrameTooLarge);
        }
        if self.items.len() >= self.capacity {
            if priority == Priority::Emergency {
                if let Some(pos) = self
                    .items
                    .iter()
                    .position(|e| e.priority < Priority::Emergency)
                {
                    self.items.remove(pos);
                } else if self.policy == QueueOverflowPolicy::DropOldest {
                    let _ = self.items.pop_front();
                } else {
                    return Err(WireError::FrameTooLarge);
                }
            } else if self.policy == QueueOverflowPolicy::DropOldest
                && let Some(pos) = self
                    .items
                    .iter()
                    .position(|e| e.priority < Priority::Emergency)
            {
                self.items.remove(pos);
            } else {
                return Err(WireError::FrameTooLarge);
            }
        }
        let entry = QueueEntry {
            priority,
            item,
            sent_ms,
            deadline_ms,
        };
        if priority == Priority::Emergency {
            let insert_at = self
                .items
                .iter()
                .position(|e| e.priority < Priority::Emergency)
                .unwrap_or(self.items.len());
            self.items.insert(insert_at, entry);
        } else {
            self.items.push_back(entry);
        }
        Ok(())
    }

 /// Evicts all queued items whose `deadline_ms > 0` has expired according to `clock`.
    pub fn drain_stale(&mut self, clock: &dyn MonotonicClockPort) -> usize {
        let now = clock.now_ms();
        let before = self.items.len();
        self.items
            .retain(|e| e.deadline_ms == 0 || now.saturating_sub(e.sent_ms) < e.deadline_ms);
        before.saturating_sub(self.items.len())
    }

 /// Pops the next item.
    pub fn pop(&mut self) -> Option<(Priority, T)> {
        self.items.pop_front().map(|e| (e.priority, e.item))
    }

 /// Returns current queue length.
    pub fn len(&self) -> usize {
        self.items.len()
    }

 /// Returns `true` if empty.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

/// Fuzz-target entry helper for `fuzz_wire_reassembler`.
pub fn fuzz_parse_wire(data: &[u8]) {
    let mut buf = [0_u8; 512];
    let step_a = usize::from(data.first().copied().unwrap_or(1) & 0x07).max(1);
    let mut sent = Reassembler::new(FramingMode::SentinelDelimited);
    for chunk in data.chunks(step_a) {
        if let Ok(FeedOutcome::FrameReady { frame_len: flen, .. }) = sent.feed(chunk, &mut buf) {
            #[cfg(not(feature = "framing-cobs"))]
            let _ = flen;
            #[cfg(feature = "framing-cobs")]
            {
                let mut dec = [0_u8; 512];
                if let Ok(raw_len) = crate::codec::cobs_decode(&buf[..flen], &mut dec) {
                    let _ = crate::codec::verify_crc32c(&dec[..raw_len]);
                    let _ = crate::envelope::Envelope::decode(
                        &dec[..raw_len],
                        orion_contracts::ProtocolVersion::CURRENT,
                    );
                }
            }
            sent.release();
        }
    }
    let step_b = usize::from(data.get(1).copied().unwrap_or(2) & 0x07).max(1);
    let mut pref = Reassembler::new(FramingMode::LengthPrefixed);
    for chunk in data.chunks(step_b) {
        if let Ok(FeedOutcome::FrameReady { frame_len, .. }) = pref.feed(chunk, &mut buf) {
            let _ = crate::codec::validate_tlv_slice(&buf[..frame_len], 0);
            let _ = validate_tlv_utf8_string(&buf[..frame_len]);
            pref.release();
        }
    }
    #[cfg(feature = "hmac")]
    if data.len() >= 32 {
        let key = [0x42_u8; 32];
        let split = data.len() - 32;
        let mut tag = [0_u8; 32];
        tag.copy_from_slice(&data[split..]);
        let _ = crate::codec::verify_frame_hmac(&key, &data[..split], &tag);
    }
}
