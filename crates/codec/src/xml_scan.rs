//! Non-recursive bounded XML 1.0 scanner with strict anti-XXE defaults
//! (`#![no_std]` + `alloc`).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Policy governing `<!DOCTYPE ...>` declarations encountered by [`XmlScanner`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum DoctypePolicy {
    /// Reject any `<!DOCTYPE` declaration immediately (default anti-XXE posture).
    #[default]
    Reject,
    /// Emit `XmlToken::Doctype` without ever expanding external or internal entities.
    EmitToken,
}

/// Resource limits enforced by [`XmlScanner`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XmlLimits {
    /// Maximum bytes in any single token (tag, text, CDATA, comment).
    pub max_token_bytes: usize,
    /// Maximum attributes allowed on one element start/empty tag.
    pub max_attributes: usize,
    /// Maximum element nesting depth tracked by the iterative stack.
    pub max_depth: usize,
    /// Policy for `<!DOCTYPE ...>` declarations.
    pub doctype: DoctypePolicy,
}

impl Default for XmlLimits {
    fn default() -> Self {
        Self {
            max_token_bytes: 64 * 1024,
            max_attributes: 64,
            max_depth: 64,
            doctype: DoctypePolicy::Reject,
        }
    }
}

/// Error returned by [`XmlScanner`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum XmlScanError {
    /// Encountered `<!DOCTYPE` while [`DoctypePolicy::Reject`] is active.
    DoctypeForbidden,
    /// Malformed XML tag, attribute, comment, CDATA, or entity reference.
    MalformedXml,
    /// Duplicate attribute name on the same element.
    DuplicateAttribute,
    /// Closing tag does not match the currently open element or unclosed tags remain at EOF.
    MismatchedTag,
    /// Token size, attribute count, or element depth exceeded [`XmlLimits`].
    LimitExceeded,
}

impl fmt::Display for XmlScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DoctypeForbidden => f.write_str("XML DOCTYPE declaration is forbidden"),
            Self::MalformedXml => f.write_str("malformed XML token"),
            Self::DuplicateAttribute => f.write_str("duplicate XML attribute"),
            Self::MismatchedTag => f.write_str("mismatched or unclosed XML element"),
            Self::LimitExceeded => f.write_str("XML scanner limit exceeded"),
        }
    }
}

impl core::error::Error for XmlScanError {}

/// Token yielded by [`XmlScanner::next_token`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum XmlToken {
    /// Opening element `<name attrs...>`.
    StartTag {
        /// Element tag name.
        name: String,
        /// Validated `(name, unescaped_value)` attributes in wire order.
        attrs: Vec<(String, String)>,
    },
    /// Self-closing element `<name attrs.../>`.
    EmptyTag {
        /// Element tag name.
        name: String,
        /// Validated `(name, unescaped_value)` attributes in wire order.
        attrs: Vec<(String, String)>,
    },
    /// Closing element `</name>`.
    EndTag(String),
    /// Unescaped character data between tags.
    Text(String),
    /// Raw `<![CDATA[...]]>` text payload.
    Cdata(String),
    /// Comment `<!-- ... -->` body.
    Comment(String),
    /// Processing instruction / XML declaration `<?...?>`.
    Pi(String),
    /// Raw `<!DOCTYPE ...>` payload (only when [`DoctypePolicy::EmitToken`] is selected).
    Doctype(String),
}

/// Iterative, stack-bounded XML 1.0 scanner (zero recursion, zero XXE entity expansion).
#[derive(Debug, Clone)]
pub struct XmlScanner<'a> {
    input: &'a str,
    pos: usize,
    limits: XmlLimits,
    open_stack: Vec<String>,
}

impl<'a> XmlScanner<'a> {
    /// Creates a new iterative scanner over `input` with `limits`.
    #[must_use]
    pub const fn new(input: &'a str, limits: XmlLimits) -> Self {
        Self {
            input,
            pos: 0,
            limits,
            open_stack: Vec::new(),
        }
    }

    /// Reads the next [`XmlToken`], or `Ok(None)` at clean EOF (verifying all open tags closed).
    ///
    /// # Errors
    ///
    /// Returns [`XmlScanError`] on malformed XML, forbidden DOCTYPE, duplicate
    /// attributes, mismatched tags, or exceeded [`XmlLimits`].
    pub fn next_token(&mut self) -> Result<Option<XmlToken>, XmlScanError> {
        if self.pos >= self.input.len() {
            if !self.open_stack.is_empty() {
                return Err(XmlScanError::MismatchedTag);
            }
            return Ok(None);
        }
        let rest = &self.input[self.pos..];
        if !rest.starts_with('<') {
            return self.scan_text().map(Some);
        }
        if rest.starts_with("<!--") {
            return self.scan_delimited("<!--", "-->").map(|s| Some(XmlToken::Comment(s)));
        }
        if rest.starts_with("<![CDATA[") {
            return self.scan_delimited("<![CDATA[", "]]>").map(|s| Some(XmlToken::Cdata(s)));
        }
        if rest.starts_with("<?") {
            return self.scan_delimited("<?", "?>").map(|s| Some(XmlToken::Pi(s)));
        }
        if rest.len() >= 9 && rest.as_bytes()[..9].eq_ignore_ascii_case(b"<!doctype") {
            if self.limits.doctype == DoctypePolicy::Reject {
                return Err(XmlScanError::DoctypeForbidden);
            }
            return self.scan_doctype().map(Some);
        }
        if rest.starts_with("</") {
            return self.scan_end_tag().map(Some);
        }
        self.scan_start_or_empty_tag().map(Some)
    }

    fn scan_text(&mut self) -> Result<XmlToken, XmlScanError> {
        let rest = &self.input[self.pos..];
        let end = rest.find('<').unwrap_or(rest.len());
        if end > self.limits.max_token_bytes {
            return Err(XmlScanError::LimitExceeded);
        }
        let raw = &rest[..end];
        self.pos += end;
        Ok(XmlToken::Text(unescape_xml_entities(raw)?))
    }

    fn scan_delimited(&mut self, open: &str, close: &str) -> Result<String, XmlScanError> {
        let after_open = &self.input[self.pos + open.len()..];
        let end = after_open.find(close).ok_or(XmlScanError::MalformedXml)?;
        if end > self.limits.max_token_bytes {
            return Err(XmlScanError::LimitExceeded);
        }
        let body = String::from(&after_open[..end]);
        self.pos += open.len() + end + close.len();
        Ok(body)
    }

    fn scan_doctype(&mut self) -> Result<XmlToken, XmlScanError> {
        let rest = &self.input[self.pos..];
        let mut depth = 0_usize;
        let mut quote: Option<char> = None;
        let mut found = None;
        for (idx, ch) in rest.char_indices() {
            if idx > self.limits.max_token_bytes {
                return Err(XmlScanError::LimitExceeded);
            }
            if let Some(q) = quote {
                if ch == q {
                    quote = None;
                }
                continue;
            }
            match ch {
                '"' | '\'' => quote = Some(ch),
                '[' => depth += 1,
                ']' => depth = depth.saturating_sub(1),
                '>' if depth == 0 => {
                    found = Some(idx);
                    break;
                }
                _ => {}
            }
        }
        let end = found.ok_or(XmlScanError::MalformedXml)?;
        let body = String::from(rest[9..end].trim());
        self.pos += end + 1;
        Ok(XmlToken::Doctype(body))
    }

    fn scan_end_tag(&mut self) -> Result<XmlToken, XmlScanError> {
        let after = &self.input[self.pos + 2..];
        let end = after.find('>').ok_or(XmlScanError::MalformedXml)?;
        if end > self.limits.max_token_bytes {
            return Err(XmlScanError::LimitExceeded);
        }
        let name = after[..end].trim();
        if !is_valid_xml_name(name) {
            return Err(XmlScanError::MalformedXml);
        }
        let Some(expected) = self.open_stack.pop() else {
            return Err(XmlScanError::MismatchedTag);
        };
        if expected != name {
            return Err(XmlScanError::MismatchedTag);
        }
        self.pos += 2 + end + 1;
        Ok(XmlToken::EndTag(String::from(name)))
    }

    fn scan_start_or_empty_tag(&mut self) -> Result<XmlToken, XmlScanError> {
        let rest = &self.input[self.pos + 1..];
        let end = find_tag_close(rest, self.limits.max_token_bytes)?;
        let inside = &rest[..end];
        let (body, is_empty) = match inside.strip_suffix('/') {
            Some(trimmed) => (trimmed.trim_end(), true),
            None => (inside.trim_end(), false),
        };
        let (name, attr_str) = split_xml_name(body)?;
        let attrs = parse_attributes(attr_str, self.limits.max_attributes)?;
        self.pos += 1 + end + 1;
        if is_empty {
            Ok(XmlToken::EmptyTag {
                name: String::from(name),
                attrs,
            })
        } else {
            if self.open_stack.len() >= self.limits.max_depth {
                return Err(XmlScanError::LimitExceeded);
            }
            self.open_stack.push(String::from(name));
            Ok(XmlToken::StartTag {
                name: String::from(name),
                attrs,
            })
        }
    }
}

fn find_tag_close(rest: &str, max_bytes: usize) -> Result<usize, XmlScanError> {
    let mut quote: Option<u8> = None;
    for (idx, b) in rest.bytes().enumerate() {
        if idx > max_bytes {
            return Err(XmlScanError::LimitExceeded);
        }
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if matches!(b, b'"' | b'\'') {
            quote = Some(b);
        } else if b == b'>' {
            return Ok(idx);
        }
    }
    Err(XmlScanError::MalformedXml)
}

fn split_xml_name(body: &str) -> Result<(&str, &str), XmlScanError> {
    let split_at = body
        .bytes()
        .position(|b| b.is_ascii_whitespace())
        .unwrap_or(body.len());
    let name = &body[..split_at];
    if !is_valid_xml_name(name) {
        return Err(XmlScanError::MalformedXml);
    }
    Ok((name, body[split_at..].trim_start()))
}

fn parse_attributes(mut s: &str, max_attrs: usize) -> Result<Vec<(String, String)>, XmlScanError> {
    let mut attrs: Vec<(String, String)> = Vec::new();
    while !s.is_empty() {
        if attrs.len() >= max_attrs {
            return Err(XmlScanError::LimitExceeded);
        }
        let eq = s.find('=').ok_or(XmlScanError::MalformedXml)?;
        let name = s[..eq].trim();
        if !is_valid_xml_name(name) {
            return Err(XmlScanError::MalformedXml);
        }
        if attrs.iter().any(|(existing, _)| existing == name) {
            return Err(XmlScanError::DuplicateAttribute);
        }
        let after_eq = s[eq + 1..].trim_start();
        let quote = after_eq.as_bytes().first().copied().ok_or(XmlScanError::MalformedXml)?;
        if !matches!(quote, b'"' | b'\'') {
            return Err(XmlScanError::MalformedXml);
        }
        let val_rest = &after_eq[1..];
        let close = val_rest.find(char::from(quote)).ok_or(XmlScanError::MalformedXml)?;
        let raw_val = &val_rest[..close];
        let unescaped = unescape_xml_entities(raw_val)?;
        attrs.push((String::from(name), unescaped));
        s = val_rest[close + 1..].trim_start();
    }
    Ok(attrs)
}

fn is_valid_xml_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    let first_ok = first.is_ascii_alphabetic() || matches!(first, '_' | ':');
    first_ok
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
}

fn unescape_xml_entities(input: &str) -> Result<String, XmlScanError> {
    if !input.contains('&') {
        return Ok(String::from(input));
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let semi = after.find(';').ok_or(XmlScanError::MalformedXml)?;
        let entity = &after[..semi];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            num if num.starts_with("#x") || num.starts_with("#X") => {
                let code = u32::from_str_radix(&num[2..], 16).map_err(|_e| XmlScanError::MalformedXml)?;
                let ch = char::from_u32(code)
                    .filter(|&c| is_valid_xml_char(c))
                    .ok_or(XmlScanError::MalformedXml)?;
                out.push(ch);
            }
            num if num.starts_with('#') => {
                let code = num[1..].parse::<u32>().map_err(|_e| XmlScanError::MalformedXml)?;
                let ch = char::from_u32(code)
                    .filter(|&c| is_valid_xml_char(c))
                    .ok_or(XmlScanError::MalformedXml)?;
                out.push(ch);
            }
            _ => return Err(XmlScanError::MalformedXml),
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn is_valid_xml_char(ch: char) -> bool {
    let code = u32::from(ch);
    matches!(code, 0x09 | 0x0A | 0x0D | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x1_0000..=0x10_FFFF)
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    use super::{DoctypePolicy, XmlLimits, XmlScanError, XmlScanner, XmlToken};

    #[test]
    fn scans_xml_iteratively_rejects_xxe_doctype_and_duplicate_attrs() {
        let mut xxe = XmlScanner::new("<!DOCTYPE foo [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><a/>", XmlLimits::default());
        assert_eq!(xxe.next_token(), Err(XmlScanError::DoctypeForbidden));

        let mut dup = XmlScanner::new("<a x=\"1\" x=\"2\"/>", XmlLimits::default());
        assert_eq!(dup.next_token(), Err(XmlScanError::DuplicateAttribute));

        let doc = "<?xml version=\"1.0\"?><root k=\"a&amp;b\"><!--hi--><![CDATA[<raw>]]><empty/></root>";
        let mut sc = XmlScanner::new(doc, XmlLimits { doctype: DoctypePolicy::Reject, ..XmlLimits::default() });
        let mut tokens = Vec::new();
        while let Some(tok) = sc.next_token().expect("tok") {
            tokens.push(tok);
        }
        assert!(matches!(tokens[0], XmlToken::Pi(_)));
        assert!(matches!(tokens[1], XmlToken::StartTag { ref name, .. } if name == "root"));
        assert!(matches!(tokens[3], XmlToken::Cdata(ref s) if s == "<raw>"));
        assert!(matches!(tokens[5], XmlToken::EndTag(ref n) if n == "root"));
    }
}
