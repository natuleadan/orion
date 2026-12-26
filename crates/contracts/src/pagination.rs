//! Validated output envelopes for offset and cursor pagination.
//!
//! Input discipline lives in [`PageRequest`] and the
//! data crate's cursor request; these envelopes mirror it on the way out:
//! `u64` counts checked without overflow, a page that never exceeds its
//! limit or runs past the reported total, and an opaque continuation
//! token that is absent exactly when no further page is known.

#[cfg(feature = "alloc")]
use core::fmt::Write as _;

use crate::error::{DomainError, ErrorKind};
use crate::limits::PageRequest;

/// One offset-paginated page plus its coherence with the full result set.
#[derive(Debug, PartialEq, Eq, Hash)]
pub struct PageEnvelope<'a, T> {
    items: &'a [T],
    total: u64,
    offset: u64,
    limit: u64,
}

impl<T> Clone for PageEnvelope<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for PageEnvelope<'_, T> {}

impl<'a, T> PageEnvelope<'a, T> {
    /// Creates a validated page envelope.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] when `limit` is zero, when the
    /// page holds more items than `limit`, when `offset` plus the item
    /// count overflows, when the page runs past `total`, or when the page
    /// is empty before the reported total is reached.
    ///
    /// # Examples
    ///
    /// ```
    /// # fn main() -> Result<(), orion_contracts::DomainError> {
    /// use orion_contracts::pagination::PageEnvelope;
    ///
    /// let items = [1_u32, 2, 3];
    /// let page = PageEnvelope::new(&items, 10, 0, 3)?;
    /// assert_eq!(page.next_offset(), Some(3));
    /// assert!(page.has_more());
    /// #     Ok(())
    /// # }
    /// ```
    pub fn new(items: &'a [T], total: u64, offset: u64, limit: u64) -> Result<Self, DomainError> {
        let count = u64::try_from(items.len()).map_err(|_conversion| {
            DomainError::new(
                ErrorKind::InvalidInput,
                "PAGE_ITEMS_OVERFLOW",
                "page item count overflows u64",
            )
        })?;
        if limit == 0 {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "PAGE_LIMIT_INVALID",
                "page limit must be at least 1",
            ));
        }
        if count > limit {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "PAGE_ITEMS_EXCEED_LIMIT",
                "page holds more items than its limit",
            ));
        }
        let end = offset.checked_add(count).ok_or_else(|| {
            DomainError::new(
                ErrorKind::InvalidInput,
                "PAGE_OFFSET_OVERFLOW",
                "page offset arithmetic overflows u64",
            )
        })?;
        if end > total {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "PAGE_BEYOND_TOTAL",
                "page runs past the reported total",
            ));
        }
        if count == 0 && end < total {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "PAGE_EMPTY_MID_PAGE",
                "empty page before reported total",
            ));
        }
        Ok(Self { items, total, offset, limit })
    }

    /// Creates a validated envelope coherent with a [`PageRequest`].
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`PageEnvelope::new`], using the
    /// request offset and limit.
    ///
    /// # Examples
    ///
    /// ```
    /// # fn main() -> Result<(), orion_contracts::DomainError> {
    /// use orion_contracts::PageRequest;
    /// use orion_contracts::pagination::PageEnvelope;
    ///
    /// let items = [1_u32, 2];
    /// let request = PageRequest::new(4, 2, 100)?;
    /// let page = PageEnvelope::for_request(&items, 9, request)?;
    /// assert_eq!(page.next_offset(), Some(6));
    /// #     Ok(())
    /// # }
    /// ```
    pub fn for_request(
        items: &'a [T],
        total: u64,
        request: PageRequest,
    ) -> Result<Self, DomainError> {
        Self::new(items, total, request.offset(), request.limit())
    }

    /// Returns the items on this page.
    #[must_use]
    pub const fn items(&self) -> &'a [T] {
        self.items
    }

    /// Returns the total item count of the full result set.
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.total
    }

    /// Returns the zero-based offset of this page.
    #[must_use]
    pub const fn offset(&self) -> u64 {
        self.offset
    }

    /// Returns the effective page limit.
    #[must_use]
    pub const fn limit(&self) -> u64 {
        self.limit
    }

    /// Renders the envelope metadata as JSON (`total`/`offset`/`limit`).
    ///
    /// Items are rendered by the consumer's codec; this covers the
    /// envelope fields only, e.g. `{"total":10,"offset":0,"limit":3}`.
    #[cfg(feature = "alloc")]
    #[must_use]
    pub fn metadata_json(&self) -> alloc::string::String {
        alloc::format!(
            "{{\"total\":{},\"offset\":{},\"limit\":{}}}",
            self.total, self.offset, self.limit
        )
    }

    /// Renders a complete paginated JSON document around `items_json_array`.
    #[cfg(feature = "alloc")]
    #[must_use]
    pub fn to_json_with_items(&self, items_json_array: &str) -> alloc::string::String {
        alloc::format!(
            "{{\"items\":{items_json_array},\"meta\":{{\"total\":{},\"offset\":{},\"limit\":{},\"has_more\":{}}}}}",
            self.total,
            self.offset,
            self.limit,
            self.has_more()
        )
    }

    /// Returns the offset of the next page, or `None` on the last page.
    #[must_use]
    pub fn next_offset(&self) -> Option<u64> {
        let count = u64::try_from(self.items.len()).ok()?;
        let end = self.offset.checked_add(count)?;
        if end < self.total { Some(end) } else { None }
    }

    /// Returns the number of pages needed to hold the total.
    #[must_use]
    pub const fn total_pages(&self) -> u64 {
        if self.limit == 0 { 0 } else { self.total.div_ceil(self.limit) }
    }

    /// Returns whether more items exist beyond this page.
    #[must_use]
    pub fn has_more(&self) -> bool {
        self.next_offset().is_some()
    }
}

/// One cursor-paginated page plus its opaque continuation token.
#[derive(Debug, PartialEq, Eq, Hash)]
pub struct CursorEnvelope<'a, T> {
    items: &'a [T],
    next_cursor: Option<&'a str>,
    limit: u64,
}

impl<T> Clone for CursorEnvelope<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for CursorEnvelope<'_, T> {}

impl<'a, T> CursorEnvelope<'a, T> {
    /// Creates a validated cursor envelope.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] when `limit` is zero, when the
    /// page holds more items than `limit`, or when a present continuation
    /// token is empty.
    ///
    /// # Examples
    ///
    /// ```
    /// # fn main() -> Result<(), orion_contracts::DomainError> {
    /// use orion_contracts::pagination::CursorEnvelope;
    ///
    /// let items = [1_u32, 2];
    /// let page = CursorEnvelope::new(&items, 2, Some("tok-1"))?;
    /// assert!(page.has_more());
    /// assert_eq!(page.next_cursor(), Some("tok-1"));
    /// #     Ok(())
    /// # }
    /// ```
    pub fn new(
        items: &'a [T],
        limit: u64,
        next_cursor: Option<&'a str>,
    ) -> Result<Self, DomainError> {
        let count = u64::try_from(items.len()).map_err(|_conversion| {
            DomainError::new(
                ErrorKind::InvalidInput,
                "PAGE_ITEMS_OVERFLOW",
                "page item count overflows u64",
            )
        })?;
        if limit == 0 {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "PAGE_LIMIT_INVALID",
                "page limit must be at least 1",
            ));
        }
        if count > limit {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "PAGE_ITEMS_EXCEED_LIMIT",
                "page holds more items than its limit",
            ));
        }
        if next_cursor == Some("") {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "PAGE_CURSOR_EMPTY",
                "continuation cursor must not be empty",
            ));
        }
        Ok(Self { items, next_cursor, limit })
    }

    /// Returns the items on this page.
    #[must_use]
    pub const fn items(&self) -> &'a [T] {
        self.items
    }

    /// Renders the envelope metadata as JSON (`next_cursor`/`limit`).
    ///
    /// Items are rendered by the consumer's codec; the cursor token
    /// is JSON-escaped here.
    #[cfg(feature = "alloc")]
    #[must_use]
    pub fn metadata_json(&self) -> alloc::string::String {
        let cursor = match self.next_cursor {
            Some(token) => alloc::format!("\"{}\"", escape_json_token(token)),
            None => alloc::string::String::from("null"),
        };
        alloc::format!("{{\"next_cursor\":{cursor},\"limit\":{}}}", self.limit)
    }

    /// Renders a complete cursor-paginated JSON document around `items_json_array`.
    #[cfg(feature = "alloc")]
    #[must_use]
    pub fn to_json_with_items(&self, items_json_array: &str) -> alloc::string::String {
        let cursor = match self.next_cursor {
            Some(token) => alloc::format!("\"{}\"", escape_json_token(token)),
            None => alloc::string::String::from("null"),
        };
        alloc::format!(
            "{{\"items\":{items_json_array},\"meta\":{{\"limit\":{},\"next_cursor\":{cursor},\"has_more\":{}}}}}",
            self.limit,
            self.has_more()
        )
    }

    /// Returns the opaque continuation token, when another page exists.
    #[must_use]
    pub const fn next_cursor(&self) -> Option<&'a str> {
        self.next_cursor
    }

    /// Returns the effective page limit.
    #[must_use]
    pub const fn limit(&self) -> u64 {
        self.limit
    }

    /// Returns whether a continuation token is present.
    #[must_use]
    pub const fn has_more(&self) -> bool {
        self.next_cursor.is_some()
    }
}

#[cfg(feature = "alloc")]
fn escape_json_token(token: &str) -> alloc::string::String {
    let mut out = alloc::string::String::with_capacity(token.len());
    for ch in token.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if ch.is_control() => {
                let _ = write!(out, "\\u{:04x}", u32::from(ch));
            }
            ch => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    use super::{CursorEnvelope, PageEnvelope};
    use crate::limits::PageRequest;

    #[test]
    fn page_coherence_and_next_offset() {
        let items = [1_u32, 2, 3];
        let page = PageEnvelope::new(&items, 10, 0, 3).expect("valid page");
        assert_eq!(page.next_offset(), Some(3));
        assert!(page.has_more());

        let last = PageEnvelope::new(&items, 6, 3, 3).expect("last page");
        assert_eq!(last.next_offset(), None, "page ending at total has no next");
        assert!(!last.has_more());

        let no_items: [u32; 0] = [];
        let empty = PageEnvelope::new(&no_items, 0, 0, 5).expect("empty result");
        assert_eq!(empty.next_offset(), None);

        let at_end = PageEnvelope::new(&no_items, 5, 5, 5).expect("empty page at total");
        assert_eq!(at_end.next_offset(), None, "empty page at total is the last page");

        let short_last = PageEnvelope::new(&items[..2], 5, 3, 5).expect("short last page");
        assert_eq!(short_last.next_offset(), None, "short page reaching total ends the set");
    }

    #[test]
    fn page_beyond_total_and_overflow_are_rejected() {
        let items = [1_u32, 2, 3];
        let err = PageEnvelope::new(&items, 5, 3, 3).expect_err("page past total");
        assert_eq!(err.code(), "PAGE_BEYOND_TOTAL");
        let err = PageEnvelope::new(&items, u64::MAX, u64::MAX, 3).expect_err("offset overflow");
        assert_eq!(err.code(), "PAGE_OFFSET_OVERFLOW");
        let err = PageEnvelope::new(&items, 10, 0, 0).expect_err("zero limit");
        assert_eq!(err.code(), "PAGE_LIMIT_INVALID");
        let err = PageEnvelope::new(&items, 10, 0, 2).expect_err("items over limit");
        assert_eq!(err.code(), "PAGE_ITEMS_EXCEED_LIMIT");
        let no_items: [u32; 0] = [];
        let err = PageEnvelope::new(&no_items, 5, 6, 5).expect_err("empty page past total");
        assert_eq!(err.code(), "PAGE_BEYOND_TOTAL");
        let err = PageEnvelope::new(&no_items, 5, 0, 5).expect_err("empty mid-set page");
        assert_eq!(err.code(), "PAGE_EMPTY_MID_PAGE");
    }

    #[test]
    fn envelope_for_request_mirrors_request_window() {
        let items = [1_u32, 2];
        let request = PageRequest::new(4, 2, 100).expect("valid request");
        let page = PageEnvelope::for_request(&items, 9, request).expect("valid envelope");
        assert_eq!(page.offset(), 4);
        assert_eq!(page.limit(), 2);
        assert_eq!(page.next_offset(), Some(6));
    }

    #[test]
    fn cursor_envelope_validation() {
        let items = [1_u32, 2];
        let page = CursorEnvelope::new(&items, 2, Some("tok-1")).expect("valid cursor page");
        assert!(page.has_more());
        assert_eq!(page.next_cursor(), Some("tok-1"));

        let end = CursorEnvelope::new(&items, 2, None).expect("final page");
        assert!(!end.has_more());

        let err = CursorEnvelope::new(&items, 2, Some("")).expect_err("empty token");
        assert_eq!(err.code(), "PAGE_CURSOR_EMPTY");
        let err = CursorEnvelope::new(&items, 1, None).expect_err("items over limit");
        assert_eq!(err.code(), "PAGE_ITEMS_EXCEED_LIMIT");
        let err = CursorEnvelope::new(&items, 0, None).expect_err("zero limit");
        assert_eq!(err.code(), "PAGE_LIMIT_INVALID");
        let opaque = CursorEnvelope::new(&items, 5, Some(" ")).expect("whitespace token is opaque");
        assert_eq!(opaque.next_cursor(), Some(" "));
        let short_with_token =
            CursorEnvelope::new(&items, 5, Some("tok")).expect("short page may carry a token");
        assert!(short_with_token.has_more());
    }

    #[test]
    fn total_pages_rounds_up_and_handles_zero_limit() {
        let items: Vec<u32> = (0..25).collect();
        let page = PageEnvelope::new(&items[..10], 25, 0, 10).expect("page");
        assert_eq!(page.total_pages(), 3);
        let exact = PageEnvelope::new(&items[..10], 20, 0, 10).expect("page");
        assert_eq!(exact.total_pages(), 2);
        let empty = PageEnvelope::new(&items[..0], 0, 0, 10).expect("page");
        assert_eq!(empty.total_pages(), 0);
    }
}
