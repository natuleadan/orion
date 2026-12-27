//! Composition-root wiring for the JSON-RPC adapter.

use crate::builder::AppBuilder;
use orion_adapters::mcp_adapter::McpAdapter;

impl AppBuilder {
    /// Registers an MCP adapter on the final mux, regardless of call order.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_adapters::{McpAdapter, McpOriginGuard, ToolAccess, ToolPolicy};
    /// use orion_server::AppBuilder;
    ///
    /// let guard = McpOriginGuard::new(["https://app.example.test"]);
    /// let adapter = McpAdapter::new(guard)
    ///     .with_tool("echo", ToolPolicy::new(None::<String>, ToolAccess::ReadOnly, 4_096));
    /// let builder = AppBuilder::new().with_mcp(adapter);
    /// let _ = builder;
    /// ```
    #[must_use]
    pub fn with_mcp(mut self, adapter: McpAdapter) -> Self {
        self = self.with_http_adapter(Box::new(adapter));
        self
    }
}
