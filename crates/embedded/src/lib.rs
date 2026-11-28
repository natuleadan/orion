//! Pure `core` `#![no_std]` embedded edge node (`256B..=4KiB` static buffers, watchdog, `tx`/`rx`, `Cancel`).

#![no_std]
#![forbid(unsafe_code)]

use orion_contracts::{MonotonicClockPort, Priority, ProtocolVersion};
use orion_wire::{
    Envelope, FeedOutcome, FrameClass, FramingMode, Reassembler, ReplayWindow64, WireError,
    WireStatus, append_crc16, append_crc32c, cobs_decode, cobs_encode, verify_crc16, verify_crc32c,
};

/// Frame integrity checksum mode for [`EmbeddedNode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[expect(clippy::exhaustive_enums, reason = "closed embedded checksum profile")]
pub enum ChecksumMode {
 /// 4-byte CRC-32C (Castagnoli) profile for up to 4 KiB frames.
    #[default]
    Crc32c,
 /// 2-byte CRC-16/CCITT profile for compact 256 B sensor frames.
    Crc16,
}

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
    checksum: ChecksumMode,
}

impl<const CAP: usize> EmbeddedNode<CAP> {
 /// Creates an [`EmbeddedNode`] with static `CAP`-byte buffers (`256..=4096`) and CRC-32C.
    pub const fn new(min_proto: ProtocolVersion, watchdog_timeout_ms: u64, now_ms: u64) -> Self {
        const {
            assert!(CAP >= 256 && CAP <= 4096, "EmbeddedNode CAP must be 256..=4096");
        }
        Self {
            rx_buf: [0_u8; CAP],
            scratch_buf: [0_u8; CAP],
            reassembler: Reassembler::new(FramingMode::SentinelDelimited),
            replay: ReplayWindow64::new(),
            min_proto,
            watchdog: WatchdogTimer::new(watchdog_timeout_ms, now_ms),
            checksum: ChecksumMode::Crc32c,
        }
    }

 /// Creates a compact 256 B sensor [`EmbeddedNode`] using 2-byte CRC-16/CCITT framing.
    pub const fn new_sensor_crc16(
        min_proto: ProtocolVersion,
        watchdog_timeout_ms: u64,
        now_ms: u64,
    ) -> Self {
        let mut node = Self::new(min_proto, watchdog_timeout_ms, now_ms);
        node.checksum = ChecksumMode::Crc16;
        node
    }

 /// Encodes and COBS+CRC-frames an outbound [`Envelope`] into `tx_out` with trailing `0x00`.
 ///
 /// # Errors
 ///
 /// Returns [`WireError::BufferTooSmall`] if `tx_out` or internal scratch buffer is too small.
    pub fn tx_frame(&mut self, env: &Envelope<'_>, tx_out: &mut [u8]) -> Result<usize, WireError> {
        let raw_len = env.encode(&mut self.scratch_buf)?;
        let framed_len = match self.checksum {
            ChecksumMode::Crc32c => append_crc32c(&mut self.scratch_buf, raw_len)?,
            ChecksumMode::Crc16 => append_crc16(&mut self.scratch_buf, raw_len)?,
        };
        let cobs_len = cobs_encode(&self.scratch_buf[..framed_len], tx_out)?;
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
    pub fn rx_feed(
        &mut self,
        rx_chunk: &[u8],
        now_ms: u64,
    ) -> Result<Option<(Envelope<'_>, usize)>, WireError> {
        let outcome = self.reassembler.feed(rx_chunk, &mut self.rx_buf)?;
        match outcome {
            FeedOutcome::NeedMore { .. } => Ok(None),
            FeedOutcome::FrameReady {
                frame_len,
                consumed,
            } => {
                let raw_len = cobs_decode(&self.rx_buf[..frame_len], &mut self.scratch_buf)
                    .inspect_err(|_e| self.reassembler.release())?;
                self.reassembler.release();
                let data_len = match self.checksum {
                    ChecksumMode::Crc32c => verify_crc32c(&self.scratch_buf[..raw_len])?.len(),
                    ChecksumMode::Crc16 => verify_crc16(&self.scratch_buf[..raw_len])?.len(),
                };
                let env = Envelope::decode(&self.scratch_buf[..data_len], self.min_proto)?;
                self.replay.check_and_record(env.correlation_id)?;
                self.watchdog.kick(now_ms);
                Ok(Some((env, consumed)))
            }
        }
    }

 /// Feeds incoming `rx_chunk` bytes using an injected [`MonotonicClockPort`] and rejects stale frames.
 ///
 /// # Errors
 ///
 /// Returns [`WireError::ReplayDetected`] if the frame deadline has already elapsed, or decode errors.
    pub fn rx_feed_with_clock(
        &mut self,
        rx_chunk: &[u8],
        clock: &dyn MonotonicClockPort,
        sent_ms: u64,
    ) -> Result<Option<(Envelope<'_>, usize)>, WireError> {
        let now_ms = clock.now_ms();
        let Some((env, consumed)) = self.rx_feed(rx_chunk, now_ms)? else {
            return Ok(None);
        };
        if env.is_stale_with_clock(clock, sent_ms) {
            return Err(WireError::ReplayDetected);
        }
        Ok(Some((env, consumed)))
    }

 /// Evaluates the watchdog against `clock`; when expired, emits a fail-closed `Cancel` frame
 /// (`Priority::Emergency`) into `tx_out` and resets the watchdog kick timestamp.
 ///
 /// # Errors
 ///
 /// Returns [`WireError::BufferTooSmall`] if `tx_out` cannot hold the cancel frame.
    pub fn poll_watchdog_cancel(
        &mut self,
        clock: &dyn MonotonicClockPort,
        correlation_id: u64,
        tx_out: &mut [u8],
    ) -> Result<Option<usize>, WireError> {
        let now_ms = clock.now_ms();
        if !self.watchdog.is_expired(now_ms) {
            return Ok(None);
        }
        let cancel = Self::cancel_envelope(correlation_id);
        let written = self.tx_frame(&cancel, tx_out)?;
        self.watchdog.kick(now_ms);
        Ok(Some(written))
    }

 /// Builds a `Cancel` frame for `correlation_id`.
    pub const fn cancel_envelope(correlation_id: u64) -> Envelope<'static> {
        Envelope {
            version: Envelope::VERSION_1,
            class: FrameClass::Cancel,
            priority: Priority::Emergency,
            extra_flags: 0,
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
