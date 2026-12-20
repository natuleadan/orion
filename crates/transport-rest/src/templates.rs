//! Pluggable template rendering for handlers.
//!
//! An engine renders a named template with a JSON-shaped data document,
//! optionally wrapping the result in one or more layouts (each layout
//! receives the inner output as its `body`).
//! Implementations are consumer-owned; the directions of travel for the
//! built-in directory engine live in the facade crate.

use orion_codec::JsonValue;

use crate::error::RestError;

/// Template rendering engine.
///
/// # Errors
///
/// Implementations return [`RestError`] for missing templates/layouts,
/// unreadable files, and render failures; handlers typically map those to
/// `500` responses.
pub trait TemplateEngine: Send + Sync {
    /// Renders `name` with `data`, then wraps it in each layout in order.
    ///
    /// # Errors
    ///
    /// Returns [`RestError`] when the template or a layout cannot be
    /// loaded or rendered.
    fn present(&self, name: &str, data: &JsonValue, layouts: &[&str]) -> Result<String, RestError>;

    /// Drops any cached templates. The default is a no-op for engines
    /// that read through to storage on every render.
    ///
    /// # Errors
    ///
    /// Returns [`RestError`] when the reload itself fails.
    fn refresh(&self) -> Result<(), RestError> {
        Ok(())
    }
}
