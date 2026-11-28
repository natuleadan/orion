//! HTML escaping and [`SafeStr`] wrapper (`#![no_std] + alloc`).

use alloc::string::String;

/// Escapes HTML special characters (`&`, `<`, `>`, `"`, `'`, `/`) for safe rendering.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            '/' => out.push_str("&#x2F;"),
            _ => out.push(ch),
        }
    }
    out
}

/// HTML-escaped UTF-8 string wrapper preventing raw script/markup injection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeStr(String);

impl SafeStr {
    /// Escapes `raw` and wraps the sanitized result.
    pub fn from_raw(raw: &str) -> Self {
        Self(escape_html(raw))
    }

    /// Returns the sanitized HTML-escaped string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl core::fmt::Display for SafeStr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}
