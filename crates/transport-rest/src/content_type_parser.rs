//! Opt-in media-type `Content-Type` parser registry with per-parser body limits.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::error::RestError;

/// Parser callback transforming a raw request payload into canonical bytes.
pub type ContentTypeParserFn =
    Arc<dyn Fn(&[u8]) -> Result<Vec<u8>, RestError> + Send + Sync>;

/// One registered media-type parser entry with an optional per-parser body limit.
#[derive(Clone)]
pub struct ContentTypeParserEntry {
    media_type: String,
    body_limit: Option<u64>,
    parser: ContentTypeParserFn,
}

impl std::fmt::Debug for ContentTypeParserEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContentTypeParserEntry")
            .field("media_type", &self.media_type)
            .field("body_limit", &self.body_limit)
            .finish_non_exhaustive()
    }
}

/// Registry mapping normalized lowercase `type/subtype` media types to parsers.
#[derive(Clone, Default)]
pub struct ContentTypeParserRegistry {
    parsers: BTreeMap<String, ContentTypeParserEntry>,
}

impl std::fmt::Debug for ContentTypeParserRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContentTypeParserRegistry")
            .field("count", &self.parsers.len())
            .finish()
    }
}

impl ContentTypeParserRegistry {
    /// Creates an empty media-type parser registry.
    #[must_use]
    pub const fn new() -> Self {
        Self { parsers: BTreeMap::new() }
    }

    /// Registers a parser for `media_type` (`type/subtype`, case-insensitive).
    #[must_use]
    pub fn register(mut self, media_type: &str, parser: ContentTypeParserFn) -> Self {
        let key = normalize_media_type(media_type);
        self.parsers.insert(
            key.clone(),
            ContentTypeParserEntry { media_type: key, body_limit: None, parser },
        );
        self
    }

    /// Registers a parser for `media_type` with a dedicated `body_limit` in bytes.
    #[must_use]
    pub fn register_with_limit(
        mut self,
        media_type: &str,
        body_limit: u64,
        parser: ContentTypeParserFn,
    ) -> Self {
        let key = normalize_media_type(media_type);
        self.parsers.insert(
            key.clone(),
            ContentTypeParserEntry {
                media_type: key,
                body_limit: Some(body_limit),
                parser,
            },
        );
        self
    }

    /// Returns `true` when no parsers are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.parsers.is_empty()
    }

    /// Enforces registration (`415`) and `body_limit` (`413`) pre-parse, then invokes the parser.
    ///
    /// # Errors
    ///
    /// Returns [`RestError::UnsupportedMediaType`] when `content_type` is absent or unregistered,
    /// [`RestError::PayloadLimitExceeded`] when `body` exceeds the parser's `body_limit`,
    /// or any [`RestError`] returned by the registered parser.
    pub fn parse_body(
        &self,
        content_type: Option<&str>,
        body: &[u8],
    ) -> Result<Vec<u8>, RestError> {
        let raw = content_type.ok_or(RestError::UnsupportedMediaType)?;
        let key = normalize_media_type(raw);
        let entry = self.parsers.get(&key).ok_or(RestError::UnsupportedMediaType)?;
        if let Some(limit) = entry.body_limit
            && u64::try_from(body.len()).unwrap_or(u64::MAX) > limit
        {
            return Err(RestError::PayloadLimitExceeded);
        }
        (entry.parser)(body)
    }
}

/// Extracts and lowercases the bare `type/subtype` before any `;` parameters.
#[must_use]
pub fn normalize_media_type(raw: &str) -> String {
    raw.split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::{ContentTypeParserRegistry, normalize_media_type};
    use crate::error::RestError;
    use std::sync::Arc;

    #[test]
    fn enforces_415_pre_parse_and_per_parser_body_limit() {
        let reg = ContentTypeParserRegistry::new().register_with_limit(
            "Application/Vnd.Custom+JSON",
            8,
            Arc::new(|b| Ok(b.to_vec())),
        );
        assert_eq!(normalize_media_type("Text/Plain; charset=utf-8"), "text/plain");
        assert_eq!(
            reg.parse_body(Some("application/xml"), b"{}"),
            Err(RestError::UnsupportedMediaType)
        );
        assert_eq!(
            reg.parse_body(Some("application/vnd.custom+json; charset=utf-8"), b"123456789"),
            Err(RestError::PayloadLimitExceeded)
        );
        assert_eq!(
            reg.parse_body(Some("application/vnd.custom+json"), b"1234"),
            Ok(b"1234".to_vec())
        );
    }
}
