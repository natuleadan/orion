//! Redacted in-memory secret values.
//!
//! [`Secret`] wraps a sensitive value so derived debug output and
//! display rendering never leak it; the only ways to read the
//! inner value are explicit ([`Secret::expose`]) or consuming
//! destruction ([`Secret::into_inner`]).

#[cfg(feature = "alloc")]
use alloc::string::String;
use core::fmt;

/// A sensitive value carried without leaking through formatting.
///
/// Equality compares the inner values directly; that comparison
/// is not constant-time, so secret *comparison* belongs in
/// dedicated constant-time helpers on the exposed bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret<T> {
    value: T,
}

impl<T> Secret<T> {
    /// Wraps `value` as a redacted secret.
    #[must_use]
    pub const fn new(value: T) -> Self {
        Self { value }
    }

    /// Returns the inner value for explicit consumer use.
    #[must_use]
    pub const fn expose(&self) -> &T {
        &self.value
    }

    /// Consumes the wrapper and returns the inner value.
    #[must_use]
    pub fn into_inner(self) -> T {
        self.value
    }
}

impl<T> From<T> for Secret<T> {
    fn from(value: T) -> Self {
        Self { value }
    }
}

impl<T> fmt::Debug for Secret<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Secret").finish_non_exhaustive()
    }
}

impl<T> fmt::Display for Secret<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

/// A redacted secret text value, cleared on drop.
///
/// Dropping releases the allocation after clearing it; moving
/// clones still copies the value, so cloning a `SecretText` is
/// a deliberate act by the holder.
#[cfg(feature = "alloc")]
#[derive(Clone, PartialEq, Eq)]
pub struct SecretText {
    value: String,
}

#[cfg(feature = "alloc")]
impl SecretText {
    /// Wraps `value` as redacted secret text.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self { value: value.into() }
    }

    /// Returns the inner text for explicit consumer use.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.value
    }

    /// Consumes the wrapper and returns the inner text.
    #[must_use]
    pub fn into_inner(mut self) -> String {
        core::mem::take(&mut self.value)
    }

    /// Returns the byte length of the inner text without exposing it.
    #[must_use]
    pub fn len(&self) -> usize {
        self.value.len()
    }

    /// Returns whether the inner text is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.value.is_empty()
    }
}

#[cfg(feature = "alloc")]
impl From<&str> for SecretText {
    fn from(value: &str) -> Self {
        Self { value: String::from(value) }
    }
}

#[cfg(feature = "alloc")]
impl From<String> for SecretText {
    fn from(value: String) -> Self {
        Self { value }
    }
}

#[cfg(feature = "alloc")]
impl Drop for SecretText {
    fn drop(&mut self) {
        self.value.clear();
        self.value.shrink_to_fit();
    }
}

#[cfg(feature = "alloc")]
impl fmt::Debug for SecretText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("SecretText").finish_non_exhaustive()
    }
}

#[cfg(feature = "alloc")]
impl fmt::Display for SecretText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::String;

    use super::Secret;
    #[cfg(feature = "alloc")]
    use super::SecretText;

    #[test]
    fn formatting_never_leaks_the_inner_value() {
        let secret = Secret::new(String::from("hunter2-value"));
        let rendered = format!("{secret:?} {secret}");
        assert!(!rendered.contains("hunter2-value"), "debug/display leaked: {rendered}");
        assert_eq!(secret.expose(), "hunter2-value");
        assert_eq!(secret.into_inner(), "hunter2-value");

        let text = SecretText::new("another-secret");
        let rendered = format!("{text:?} {text}");
        assert!(!rendered.contains("another-secret"), "debug/display leaked: {rendered}");
        assert_eq!(text.expose(), "another-secret");
        assert_eq!(text.len(), "another-secret".len());
        assert!(SecretText::new("").is_empty());
    }
}
