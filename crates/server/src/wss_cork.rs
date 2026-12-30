//! Bounded WebSocket outbound frame corking and inbound JSON schema validation.

use orion_codec::json::parse_json;
use orion_codec::validate::validate_json;
use orion_contracts::schema::SchemaDescriptor;
use tokio::io::AsyncWriteExt as _;

/// Default maximum frames buffered inside [`WssCork`] before auto-flush.
pub const DEFAULT_CORK_MAX_FRAMES: usize = 64;
/// Default maximum bytes buffered inside [`WssCork`] before auto-flush (64 KiB).
pub const DEFAULT_CORK_MAX_BYTES: usize = 64 * 1024;

/// Validates an inbound UTF-8 WebSocket text payload against `schema`.
///
/// # Errors
///
/// Returns RFC 6455 close code `1007` (Invalid frame payload data) on UTF-8, JSON, or schema error.
pub fn validate_wss_json_frame(payload: &[u8], schema: &SchemaDescriptor) -> Result<(), u16> {
    let text = core::str::from_utf8(payload).map_err(|_e| 1007_u16)?;
    let value = parse_json(text).map_err(|_e| 1007_u16)?;
    validate_json(&value, schema).map_err(|_e| 1007_u16)?;
    Ok(())
}

/// Bounded outbound WebSocket frame coalescer (`cork`) flushing in a single write syscall.
#[derive(Debug)]
pub struct WssCork {
    buf: Vec<u8>,
    frame_count: usize,
    max_frames: usize,
    max_bytes: usize,
}

impl Default for WssCork {
    fn default() -> Self {
        Self::new(DEFAULT_CORK_MAX_FRAMES, DEFAULT_CORK_MAX_BYTES)
    }
}

impl WssCork {
    /// Creates a cork buffer capped at `max_frames` and `max_bytes` (clamped to `>= 1`).
    #[must_use]
    pub fn new(max_frames: usize, max_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            frame_count: 0,
            max_frames: max_frames.max(1),
            max_bytes: max_bytes.max(1),
        }
    }

    /// Buffers an encoded frame, flushing `stream` first if adding `encoded` would exceed caps.
    ///
    /// # Errors
    ///
    /// Returns any I/O error raised while flushing to `stream`.
    pub async fn push<S: tokio::io::AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
        encoded: &[u8],
    ) -> std::io::Result<()> {
        if !self.buf.is_empty()
            && (self.frame_count >= self.max_frames
                || self.buf.len().saturating_add(encoded.len()) > self.max_bytes)
        {
            self.flush(stream).await?;
        }
        self.buf.extend_from_slice(encoded);
        self.frame_count = self.frame_count.saturating_add(1);
        if self.frame_count >= self.max_frames || self.buf.len() >= self.max_bytes {
            self.flush(stream).await?;
        }
        Ok(())
    }

    /// Flushes all buffered frames to `stream` in a single `write_all` + `flush`.
    ///
    /// # Errors
    ///
    /// Returns any I/O error raised while writing or flushing `stream`.
    pub async fn flush<S: tokio::io::AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
    ) -> std::io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        stream.write_all(&self.buf).await?;
        stream.flush().await?;
        self.buf.clear();
        self.frame_count = 0;
        Ok(())
    }

    /// Number of currently buffered frames awaiting flush.
    #[must_use]
    pub const fn pending_frames(&self) -> usize {
        self.frame_count
    }
}

#[cfg(test)]
mod tests {
    use super::{WssCork, validate_wss_json_frame};
    use orion_contracts::schema::{
        FieldDescriptor, Presence, PrimitiveKind, SchemaDescriptor, SchemaNode, Sensitivity,
        UnknownFieldsPolicy,
    };
    use orion_contracts::ProjectionRole;

    static STR_NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
    static MSG_SCHEMA: SchemaDescriptor = SchemaDescriptor {
        name: "WsMsg",
        unknown_fields: UnknownFieldsPolicy::Reject,
        fields: &[FieldDescriptor {
            name: "op",
            alias: None,
            schema: &STR_NODE,
            presence: Presence::Required,
            default_value: None,
            sensitivity: Sensitivity::Normal,
            min_role: ProjectionRole::Public,
            constraints: &[],
        }],
    };

    #[test]
    fn validates_wss_json_schema_and_corks_bounded_frames() {
        assert!(validate_wss_json_frame(br#"{"op":"ping"}"#, &MSG_SCHEMA).is_ok());
        assert_eq!(validate_wss_json_frame(br#"{"op":123}"#, &MSG_SCHEMA), Err(1007));

        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
        rt.block_on(async {
            let mut cork = WssCork::new(2, 64);
            let mut sink = Vec::new();
            cork.push(&mut sink, b"abc").await.expect("push1");
            assert_eq!(cork.pending_frames(), 1);
            assert_eq!(sink.len(), 0);
            cork.push(&mut sink, b"def").await.expect("push2 auto-flushes at cap=2");
            assert_eq!(cork.pending_frames(), 0);
            assert_eq!(sink, b"abcdef");
        });
    }
}
