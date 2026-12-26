//! Local template overrides for the domain generator.
//!
//! A [`TemplateSet`] maps generated file names (`entity.rs`, `service.rs`, …)
//! to replacement contents. Overrides may use the `__PASCAL__`, `__SNAKE__`,
//! and `__PREFIX__` placeholders, substituted at render time. Loading from a
//! directory is bounded so a stray huge file cannot blow up generation.

use std::collections::BTreeMap;
use std::path::Path;

use crate::GenError;

/// Maximum number of override files loaded from one directory.
pub const MAX_TEMPLATE_OVERRIDES: usize = 32;

/// Maximum byte size of one override template file.
pub const MAX_TEMPLATE_BYTES: usize = 64 * 1024;

/// Set of local template overrides keyed by generated file name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TemplateSet {
    overrides: BTreeMap<String, String>,
}

/// Validates an override file name: a bare `*.rs` base name without separators.
fn validate_template_name(name: &str) -> Result<(), GenError> {
    let valid = !name.is_empty()
        && name.len() <= 64
        && std::path::Path::new(name).extension().is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    if !valid {
        return Err(GenError::InvalidManifestValue(format!("template name '{name}'")));
    }
    Ok(())
}

impl TemplateSet {
    /// Creates an empty template set (built-in templates win everywhere).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `content` as the override for generated file `name`.
    ///
    /// # Errors
    ///
    /// Returns [`GenError::InvalidManifestValue`] when `name` is not a bare
    /// `*.rs` file name.
    pub fn insert(&mut self, name: impl Into<String>, content: impl Into<String>) -> Result<(), GenError> {
        let name = name.into();
        validate_template_name(&name)?;
        self.overrides.insert(name, content.into());
        Ok(())
    }

    /// Loads every `*.rs` file directly under `dir` as an override.
    ///
    /// Subdirectories are skipped; the file count and per-file size are capped
    /// by [`MAX_TEMPLATE_OVERRIDES`] and [`MAX_TEMPLATE_BYTES`].
    ///
    /// # Errors
    ///
    /// Returns [`GenError`] on I/O failure, an invalid file name, or a cap breach.
    pub fn load_from_dir(dir: &Path) -> Result<Self, GenError> {
        let mut set = Self::new();
        let entries = std::fs::read_dir(dir)?;
        let mut count = 0_usize;
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            // Never follow symlinks out of the operator-supplied directory:
            // names are validated, but targets are not the operator's repo.
            if entry.file_type()?.is_symlink() {
                return Err(GenError::InvalidManifestValue(format!("template '{name}' is a symlink")));
            }
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let is_rust = std::path::Path::new(&name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"));
            if !is_rust {
                continue;
            }
            validate_template_name(&name)?;
            count += 1;
            if count > MAX_TEMPLATE_OVERRIDES {
                return Err(GenError::InvalidManifestValue(format!(
                    "template directory exceeds {MAX_TEMPLATE_OVERRIDES} overrides"
                )));
            }
            let metadata = std::fs::metadata(&path)?;
            if metadata.len() > u64::try_from(MAX_TEMPLATE_BYTES).unwrap_or(u64::MAX) {
                return Err(GenError::InvalidManifestValue(format!(
                    "template '{name}' exceeds {MAX_TEMPLATE_BYTES} bytes"
                )));
            }
            let content = std::fs::read_to_string(&path)?;
            set.overrides.insert(name, content);
        }
        Ok(set)
    }

    /// Returns the override registered for `file_name`, if any.
    #[must_use]
    pub fn get(&self, file_name: &str) -> Option<&str> {
        self.overrides.get(file_name).map(String::as_str)
    }

    /// Returns how many overrides are registered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.overrides.len()
    }

    /// Returns whether no override is registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.overrides.is_empty()
    }

    /// Returns the registered override file names in sorted order.
    #[must_use]
    pub fn names(&self) -> Vec<&str> {
        self.overrides.keys().map(String::as_str).collect()
    }

    /// Substitutes the standard placeholders in an override body.
    #[must_use]
    pub fn substitute(content: &str, pascal: &str, snake: &str, prefix: &str) -> String {
        content
            .replace("__PASCAL__", pascal)
            .replace("__SNAKE__", snake)
            .replace("__PREFIX__", prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::TemplateSet;

    #[test]
    fn template_set_validates_names_and_substitutes_placeholders() {
        let mut set = TemplateSet::new();
        assert_eq!(set.len(), 0, "new set holds no overrides");
        set.insert("entity.rs", "pub struct __PASCAL__Entity; // __SNAKE__ __PREFIX__")
            .expect("valid override");
        assert_eq!(set.len(), 1);
        assert_eq!(set.names(), ["entity.rs"]);
        let substituted = TemplateSet::substitute(
            set.get("entity.rs").expect("override present"),
            "Orders",
            "orders",
            "/orders",
        );
        assert_eq!(substituted, "pub struct OrdersEntity; // orders /orders");
        assert!(set.insert("../evil.rs", "x").is_err(), "traversal rejected");
        assert!(set.insert("notes.txt", "x").is_err(), "non-rust template rejected");
        assert!(set.insert("sub/dir.rs", "x").is_err(), "path separator rejected");
    }

    #[test]
    fn template_set_loads_rust_overrides_from_a_directory() {
        let dir = std::env::temp_dir().join(format!("natuleadan-orion-templates-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create template dir");
        std::fs::write(dir.join("service.rs"), "// custom __PASCAL__ service\n").expect("write override");
        std::fs::write(dir.join("README.md"), "ignored\n").expect("write non-template");
        let set = TemplateSet::load_from_dir(&dir).expect("load overrides");
        assert_eq!(set.names(), ["service.rs"]);
        assert_eq!(set.get("service.rs"), Some("// custom __PASCAL__ service\n"));
        let _ignored = std::fs::remove_dir_all(&dir);
    }
}
