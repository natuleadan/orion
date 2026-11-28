//! Streaming response budget and sink contracts for the REST pipeline.

use crate::error::RestError;

/// Sink receiving response chunks without buffering them inside the pipeline.
pub trait ChunkSink {
    /// Consumes one chunk.
    ///
    /// # Errors
    ///
    /// Returns [`RestError`] when the sink cannot accept the chunk.
    fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), RestError>;
}

/// O(1) byte budget applied per chunk before the chunk reaches the sink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResponseBudget {
    remaining: u64,
}

impl ResponseBudget {
    /// Creates a budget with the given response ceiling.
    pub const fn new(max_response_bytes: u64) -> Self {
        Self {
            remaining: max_response_bytes,
        }
    }

    /// Returns bytes still allowed.
    pub const fn remaining(&self) -> u64 {
        self.remaining
    }

    /// Charges one chunk before it is written.
    ///
    /// # Errors
    ///
    /// Returns [`RestError::PayloadLimitExceeded`] when the chunk exceeds the remaining budget.
    pub fn consume(&mut self, len: usize) -> Result<(), RestError> {
        let amount = u64::try_from(len).unwrap_or(u64::MAX);
        let Some(remaining) = self.remaining.checked_sub(amount) else {
            return Err(RestError::PayloadLimitExceeded);
        };
        self.remaining = remaining;
        Ok(())
    }
}

/// Whether a successful response carries a body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResponseBody {
    /// `304 Not Modified` omits the body and all compression.
    Absent,
    /// A normal response carries the buffered handler body.
    Present,
    /// A streamed response is written chunk by chunk to a sink.
    Streamed,
}

