//! Pure `core` `#![no_std]` embedded edge node (`256B..=4KiB` static buffers, watchdog, `tx`/`rx`, `Cancel`).

#![no_std]

use orion_contracts::{Priority, ProtocolVersion};
use orion_wire::{
    Envelope, FeedOutcome, FrameClass, FramingMode, Reassembler, ReplayWindow64, WireError,
    WireStatus, cobs_decode, cobs_encode, crc32c,
};

/// Hardware-independent monotonic watchdog timer (`ms` ticks).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WatchdogTimer {
    timeout_ms: u64,
    last_kick_ms: u64,
}

impl WatchdogTimer {
    /// Creates a [`WatchdogTimer`] with `timeout_ms`.
    pub const fn new(timeout_ms: u64, now_ms: u64) -> Self {
        Self {
            timeout_ms,
            last_kick_ms: now_ms,
        }
    }

    /// Kicks (resets) the watchdog at `now_ms`.
    pub const fn kick(&mut self, now_ms: u64) {
        self.last_kick_ms = now_ms;
    }

    /// Returns `true` if the watchdog has expired at `now_ms`.
    pub const fn is_expired(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.last_kick_ms) >= self.timeout_ms
    }
}

/// Pure `#![no_std]` embedded node using fixed `CAP`-byte static RX/TX buffers (`256..=4096`).
#[derive(Debug)]
pub struct EmbeddedNode<const CAP: usize> {
    rx_buf: [u8; CAP],
    scratch_buf: [u8; CAP],
    reassembler: Reassembler,
    replay: ReplayWindow64,
    min_proto: ProtocolVersion,
    watchdog: WatchdogTimer,
}

impl<const CAP: usize> EmbeddedNode<CAP> {
    /// Creates an [`EmbeddedNode`] with static `CAP`-byte buffers and a watchdog.
    pub const fn new(min_proto: ProtocolVersion, watchdog_timeout_ms: u64, now_ms: u64) -> Self {
        Self {
            rx_buf: [0_u8; CAP],
            scratch_buf: [0_u8; CAP],
            reassembler: Reassembler::new(FramingMode::SentinelDelimited),
            replay: ReplayWindow64::new(),
            min_proto,
            watchdog: WatchdogTimer::new(watchdog_timeout_ms, now_ms),
        }
    }

    /// Encodes and COBS+CRC32C-frames an outbound [`Envelope`] into `tx_out` with trailing `0x00`.
    ///
    /// # Errors
    ///
    /// Returns [`WireError::BufferTooSmall`] if `tx_out` or internal scratch buffer is too small.
    pub fn tx_frame(&mut self, env: &Envelope<'_>, tx_out: &mut [u8]) -> Result<usize, WireError> {
        let raw_len = env.encode(&mut self.scratch_buf)?;
        if raw_len + 4 > self.scratch_buf.len() {
            return Err(WireError::BufferTooSmall {
                required: raw_len + 4,
                available: self.scratch_buf.len(),
            });
        }
        let crc = crc32c(&self.scratch_buf[..raw_len]);
        self.scratch_buf[raw_len..raw_len + 4].copy_from_slice(&crc.to_le_bytes());
        let cobs_len = cobs_encode(&self.scratch_buf[..raw_len + 4], tx_out)?;
        if cobs_len >= tx_out.len() {
            return Err(WireError::BufferTooSmall {
                required: cobs_len + 1,
                available: tx_out.len(),
            });
        }
        tx_out[cobs_len] = 0x00;
        Ok(cobs_len + 1)
    }

    /// Feeds incoming `rx_chunk` bytes, returning a decoded [`Envelope`] if a full frame arrived.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] on frame overflow, corrupt COBS, CRC mismatch, or replay.
    pub fn rx_feed(&mut self, rx_chunk: &[u8], now_ms: u64) -> Result<Option<(Envelope<'_>, usize)>, WireError> {
        let outcome = self.reassembler.feed(rx_chunk, &mut self.rx_buf)?;
        match outcome {
            FeedOutcome::NeedMore { .. } => Ok(None),
            FeedOutcome::FrameReady { frame_len, consumed } => {
                let raw_len = cobs_decode(&self.rx_buf[..frame_len], &mut self.scratch_buf)
                    .inspect_err(|_e| self.reassembler.release())?;
                if raw_len < 34 {
                    self.reassembler.release();
                    return Err(WireError::Truncated);
                }
                let data_len = raw_len - 4;
                let expected_crc = u32::from_le_bytes([
                    self.scratch_buf[data_len],
                    self.scratch_buf[data_len + 1],
                    self.scratch_buf[data_len + 2],
                    self.scratch_buf[data_len + 3],
                ]);
                if crc32c(&self.scratch_buf[..data_len]) != expected_crc {
                    self.reassembler.release();
                    return Err(WireError::CrcMismatch);
                }
                self.reassembler.release();
                let env = Envelope::decode(&self.scratch_buf[..data_len], self.min_proto)?;
                self.replay.check_and_record(env.correlation_id)?;
                self.watchdog.kick(now_ms);
                Ok(Some((env, consumed)))
            }
        }
    }

    /// Builds a `Cancel` frame for `correlation_id`.
    pub const fn cancel_envelope(correlation_id: u64) -> Envelope<'static> {
        Envelope {
            version: Envelope::VERSION_1,
            class: FrameClass::Cancel,
            priority: Priority::Emergency,
            status: WireStatus::Cancelled,
            correlation_id,
            service_id: 0,
            method_id: 0,
            deadline_ms: 0,
            proto_version: ProtocolVersion::CURRENT,
            payload: &[],
        }
    }

    /// Checks whether the watchdog has expired at `now_ms`.
    pub const fn is_watchdog_expired(&self, now_ms: u64) -> bool {
        self.watchdog.is_expired(now_ms)
    }
}
