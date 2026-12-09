//! Isolated temporary directories owned by a `TestHarness` test instance.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use orion_contracts::{DomainError, ErrorKind};

use super::TestHarness;

static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

/// RAII directory removed on drop, unique per test and process.
#[derive(Debug)]
#[must_use]
pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    /// Creates an isolated directory under the system temporary root.
    ///
    /// `label` accepts only ASCII letters, digits, `-` and `_`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`InvalidInput`) for an unsafe label, or
    /// (`Internal`) when the directory cannot be created.
    pub fn new(label: &str) -> Result<Self, DomainError> {
        if label.is_empty()
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "HARNESS_TEMP_LABEL",
                "temporary directory label is unsafe",
            ));
        }
        let serial = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let name = format!("orion-facade-{label}-{}-{serial}", std::process::id());
        let path = std::env::temp_dir().join(name);
        fs::create_dir_all(&path).map_err(|_error| {
            DomainError::new(
                ErrorKind::Internal,
                "HARNESS_TEMP_CREATE",
                "temporary directory creation failed",
            )
        })?;
        Ok(Self { path })
    }

    /// Returns the isolated directory path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _removed = fs::remove_dir_all(&self.path);
    }
}

impl TestHarness {
    /// Creates a temporary directory isolated from other harness instances.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the directory cannot be created.
    pub fn temp_dir(&self) -> Result<TempDir, DomainError> {
        TempDir::new("harness")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn harness_temp_dirs_are_unique_and_cleaned_on_drop() {
        let harness = TestHarness::new();
        let first = harness.temp_dir().expect("first directory");
        let second = harness.temp_dir().expect("second directory");
        assert_ne!(first.path(), second.path(), "each test gets an isolated path");
        let file = first.path().join("state.bin");
        fs::write(&file, b"state").expect("write temp file");
        assert!(file.exists());
        let first_path = first.path().to_path_buf();
        let second_path = second.path().to_path_buf();
        drop(first);
        drop(second);
        assert!(!first_path.exists(), "drop cleans the directory");
        assert!(!second_path.exists(), "drop cleans the second directory");
    }

    #[test]
    fn unsafe_temp_labels_are_rejected() {
        assert!(TempDir::new("").is_err());
        assert!(TempDir::new("../escape").is_err());
        assert!(TempDir::new("ok-label_1").is_ok());
    }
}
