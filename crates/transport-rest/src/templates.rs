//! Pluggable template rendering for handlers.
//!
//! An engine renders a named template with a JSON-shaped data document,
//! optionally wrapping the result in one or more layouts (each layout
//! receives the inner output as its `body`).
//! Implementations are consumer-owned; the directions of travel for the
//! built-in directory engine live in the facade crate.

use std::sync::Arc;

use orion_codec::JsonValue;

use crate::error::RestError;

/// Helper function registered on an engine: receives the data
/// value named in the template expression and returns text to
/// substitute (escaped like any other value unless the raw
/// triple-brace form is used).
pub type TemplateHelperFn = Arc<dyn Fn(&JsonValue) -> String + Send + Sync>;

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

    /// Loads and prepares every template the engine owns (for
    /// example precompiling a directory tree into cache). The
    /// default is a no-op for engines that read through to storage
    /// on every render.
    ///
    /// # Errors
    ///
    /// Returns [`RestError`] when any owned template cannot be
    /// loaded.
    fn load(&self) -> Result<(), RestError> {
        Ok(())
    }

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
