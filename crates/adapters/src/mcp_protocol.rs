//! Dual-era MCP protocol negotiation (`2024-11-05` ..= `2026-07-28`) and `server/discover`.

use std::collections::BTreeMap;

use orion_codec::JsonValue;

/// JSON-RPC server error code returned when a client demands an unsupported MCP protocol version.
pub const ERROR_UNSUPPORTED_PROTOCOL_VERSION: i32 = -32_022;

/// Supported MCP specification revisions across stateful and stateless eras.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum McpProtocolVersion {
    /// Legacy 2024 revision.
    V2024_11_05,
    /// Stateful 2025 mid-year revision.
    V2025_06_18,
    /// Stateful 2025 late-year revision.
    V2025_11_25,
    /// Stateless modern revision supporting `server/discover`.
    V2026_07_28,
}

impl McpProtocolVersion {
    /// Returns the wire version identifier string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V2024_11_05 => "2024-11-05",
            Self::V2025_06_18 => "2025-06-18",
            Self::V2025_11_25 => "2025-11-25",
            Self::V2026_07_28 => "2026-07-28",
        }
    }

    /// Parses a wire version string into a known [`McpProtocolVersion`].
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "2024-11-05" => Some(Self::V2024_11_05),
            "2025-06-18" => Some(Self::V2025_06_18),
            "2025-11-25" => Some(Self::V2025_11_25),
            "2026-07-28" => Some(Self::V2026_07_28),
            _ => None,
        }
    }

    /// Returns whether this revision operates statelessly by default.
    #[must_use]
    pub const fn is_stateless_era(self) -> bool {
        matches!(self, Self::V2026_07_28)
    }

    /// All supported revisions in ascending chronological order.
    pub const ALL: [Self; 4] = [
        Self::V2024_11_05,
        Self::V2025_06_18,
        Self::V2025_11_25,
        Self::V2026_07_28,
    ];
}

/// Negotiates an MCP protocol version against `offered`.
///
/// When `offered` is `None`, defaults to [`McpProtocolVersion::V2024_11_05`] for
/// backwards compatibility. Unknown version strings fail closed with
/// [`ERROR_UNSUPPORTED_PROTOCOL_VERSION`].
///
/// # Errors
///
/// Returns `(ERROR_UNSUPPORTED_PROTOCOL_VERSION, message)` for unknown revisions.
pub fn negotiate_protocol_version(
    offered: Option<&str>,
) -> Result<McpProtocolVersion, (i32, &'static str)> {
    match offered {
        None => Ok(McpProtocolVersion::V2024_11_05),
        Some(raw) => McpProtocolVersion::parse(raw)
            .ok_or((ERROR_UNSUPPORTED_PROTOCOL_VERSION, "unsupported MCP protocol version")),
    }
}

/// Renders the stateless `server/discover` capability document listing supported revisions.
#[must_use]
pub fn render_server_discover(server_name: &str, tool_count: usize) -> JsonValue {
    let versions: Vec<JsonValue> = McpProtocolVersion::ALL
        .iter()
        .map(|v| JsonValue::String(String::from(v.as_str())))
        .collect();
    let mut root = BTreeMap::new();
    root.insert(String::from("server"), JsonValue::String(String::from(server_name)));
    root.insert(String::from("protocolVersions"), JsonValue::Array(versions));
    root.insert(String::from("stateless"), JsonValue::Bool(true));
    root.insert(
        String::from("toolCount"),
        JsonValue::Integer(i64::try_from(tool_count).unwrap_or(i64::MAX)),
    );
    JsonValue::Object(root)
}

#[cfg(test)]
mod tests {
    use super::{
        ERROR_UNSUPPORTED_PROTOCOL_VERSION, McpProtocolVersion, negotiate_protocol_version,
        render_server_discover,
    };

    #[test]
    fn negotiates_supported_eras_and_rejects_unknown_with_32022() {
        assert_eq!(negotiate_protocol_version(None), Ok(McpProtocolVersion::V2024_11_05));
        assert_eq!(
            negotiate_protocol_version(Some("2025-06-18")),
            Ok(McpProtocolVersion::V2025_06_18)
        );
        assert_eq!(
            negotiate_protocol_version(Some("2025-11-25")),
            Ok(McpProtocolVersion::V2025_11_25)
        );
        let modern = negotiate_protocol_version(Some("2026-07-28")).expect("modern");
        assert!(modern.is_stateless_era());

        let err = negotiate_protocol_version(Some("2099-01-01")).expect_err("reject");
        assert_eq!(err.0, ERROR_UNSUPPORTED_PROTOCOL_VERSION);

        let doc = render_server_discover("orion-mcp", 3);
        let orion_codec::JsonValue::Object(map) = doc else {
            panic!("discover returns object");
        };
        assert_eq!(map.get("stateless"), Some(&orion_codec::JsonValue::Bool(true)));

        let adapter = crate::mcp_adapter::McpAdapter::new(crate::mcp::McpOriginGuard::new([
            "https://app.example.com",
        ]));
        let mut headers = std::collections::BTreeMap::new();
        headers.insert(String::from("origin"), String::from("https://app.example.com"));
        headers.insert(String::from("host"), String::from("api.example.com"));
        let req = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2099-01-01"}}"#;
        let resp = adapter.handle(req, &headers).expect("mcp response");
        let text = String::from_utf8(resp.body).expect("utf8");
        assert!(text.contains("-32022"), "expected -32022 in {text}");
    }
}
