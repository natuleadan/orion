//! Egress compression eligibility rules for the REST pipeline.

/// Inputs consulted before choosing a gzip variant of a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompressionInput<'a> {
    /// Response status code.
    pub status: u16,
    /// Length of the buffered body in bytes.
    pub body_len: usize,
    /// Minimum body size eligible for compression.
    pub threshold: usize,
    /// Request target path used to detect already-compressed assets.
    pub path: &'a str,
    /// Response content type.
    pub content_type: &'a str,
    /// Request `Accept` value used to detect event streams.
    pub accept: &'a str,
}

fn is_event_stream(input: &CompressionInput<'_>) -> bool {
    let media = input.content_type.split(';').next().unwrap_or("").trim();
    media.eq_ignore_ascii_case("text/event-stream")
        || input.accept.contains("text/event-stream")
}

fn is_precompressed(input: &CompressionInput<'_>) -> bool {
    let media = input.content_type.split(';').next().unwrap_or("").trim();
    for known in [
        "image/png",
        "video/mp4",
        "application/zip",
        "application/x-zip-compressed",
    ] {
        if media.eq_ignore_ascii_case(known) {
            return true;
        }
    }
    let Some(name) = input.path.rsplit('/').next() else {
        return false;
    };
    let Some((_, extension)) = name.rsplit_once('.') else {
        return false;
    };
    matches!(
        extension.to_ascii_lowercase().as_str(),
        "png" | "mp4" | "zip"
    )
}

fn has_body(status: u16) -> bool {
    matches!(status, 200 | 206)
}

/// Reports whether gzip may be applied to the described response.
#[must_use]
pub fn compression_allowed(input: &CompressionInput<'_>) -> bool {
    // Gzip is only ever applied to whole 200 responses (never 206 ranges).
    input.status == 200
        && input.body_len >= input.threshold
        && !is_event_stream(input)
        && !is_precompressed(input)
}

/// Reports whether the response should advertise `Accept-Encoding` in `Vary`.
#[must_use]
pub fn vary_accept_encoding(input: &CompressionInput<'_>) -> bool {
    has_body(input.status)
        && !is_precompressed(input)
        && (is_event_stream(input) || input.body_len >= input.threshold)
}

#[cfg(test)]
mod tests {
    use super::{CompressionInput, compression_allowed, vary_accept_encoding};

    fn input<'a>(path: &'a str, status: u16, body_len: usize, accept: &'a str) -> CompressionInput<'a> {
        CompressionInput {
            status,
            body_len,
            threshold: 8,
            path,
            content_type: "application/json",
            accept,
        }
    }

    #[test]
    fn skips_precompressed_small_conditional_and_event_stream() {
        assert!(compression_allowed(&input("/data", 200, 512, "")));
        assert!(!compression_allowed(&input("/data", 204, 512, "")));
        assert!(!compression_allowed(&input("/data", 304, 512, "")));
        assert!(!compression_allowed(&input("/data", 200, 4, "")));
        assert!(!compression_allowed(&input("/a.png", 200, 512, "")));
        assert!(!compression_allowed(&input("/a.mp4", 200, 512, "")));
        assert!(!compression_allowed(&input("/a.zip", 200, 512, "")));
        assert!(!compression_allowed(&input("/events", 200, 512, "text/event-stream")));
        let mut stream = input("/events", 200, 512, "text/event-stream");
        stream.content_type = "text/event-stream";
        assert!(!compression_allowed(&stream), "SSE content type is excluded");
    }

    #[test]
    fn vary_tracks_negotiation_without_compressing_binary() {
        assert!(vary_accept_encoding(&input("/data", 200, 512, "")));
        assert!(!vary_accept_encoding(&input("/data", 200, 4, "")));
        assert!(!vary_accept_encoding(&input("/data", 304, 512, "")));
        assert!(!vary_accept_encoding(&input("/a.png", 200, 512, "")));
        assert!(vary_accept_encoding(
            &input("/events", 200, 4, "text/event-stream")
        ));
    }
}
