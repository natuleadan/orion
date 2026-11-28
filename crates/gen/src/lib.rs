//! Deterministic 6-file hexagonal domain module generator (`entity`, `dto`, `repository`, `service`, `controller`, `module`).

mod render;

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub use render::render_domain;

/// Maximum allowed line count per generated file.
pub const MAX_GENERATED_LINES: usize = 500;

/// Specification for generating a 6-file domain module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainSpec {
    /// Snake-case domain identifier (e.g. `orders`).
    pub name: String,
    /// Optional module route prefix (defaults to `/<name>`).
    pub route_prefix: Option<String>,
}

impl DomainSpec {
    /// Creates a new domain specification with default route prefix.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            route_prefix: None,
        }
    }

    /// Overrides the REST route prefix for the generated controller.
    #[must_use]
    pub fn with_route_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.route_prefix = Some(prefix.into());
        self
    }
}

/// A single rendered file ready to be written to disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedFile {
    /// File name relative to the domain directory.
    pub file_name: &'static str,
    /// Deterministic UTF-8 Rust source contents.
    pub content: String,
}

/// Errors returned by the domain generator.
#[non_exhaustive]
#[derive(Debug)]
pub enum GenError {
    /// Domain name is empty or contains invalid characters.
    InvalidDomainName(String),
    /// Target file already exists and overwrite is disabled.
    AlreadyExists(PathBuf),
    /// Filesystem I/O failure.
    Io(io::Error),
}

impl fmt::Display for GenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDomainName(name) => {
                write!(f, "invalid domain name '{name}': expected [a-z][a-z0-9_]*")
            }
            Self::AlreadyExists(path) => {
                write!(f, "refusing to overwrite existing file: {}", path.display())
            }
            Self::Io(err) => write!(f, "generator I/O error: {err}"),
        }
    }
}

impl std::error::Error for GenError {}

impl From<io::Error> for GenError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Validates that `name` is a safe lowercase `snake_case` identifier.
///
/// # Errors
/// Returns [`GenError::InvalidDomainName`] if `name` is empty, starts with a digit
/// or underscore, or contains non-ASCII/path characters.
pub fn validate_domain_name(name: &str) -> Result<(), GenError> {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return Err(GenError::InvalidDomainName(name.to_owned()));
    };
    if !first.is_ascii_lowercase() {
        return Err(GenError::InvalidDomainName(name.to_owned()));
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
        return Err(GenError::InvalidDomainName(name.to_owned()));
    }
    Ok(())
}

/// Writes the 6 generated domain files into `output_dir/<domain>/`.
///
/// Fails without modifying any existing file if any target file already exists.
///
/// # Errors
/// Returns [`GenError`] on invalid domain name, existing target file, or I/O error.
pub fn generate_to_dir(spec: &DomainSpec, output_dir: &Path) -> Result<Vec<PathBuf>, GenError> {
    let files = render_domain(spec)?;
    let domain_dir = output_dir.join(&spec.name);

    for file in &files {
        let target = domain_dir.join(file.file_name);
        if target.exists() {
            return Err(GenError::AlreadyExists(target));
        }
    }

    fs::create_dir_all(&domain_dir)?;
    let mut written = Vec::with_capacity(files.len());
    for file in files {
        let target = domain_dir.join(file.file_name);
        fs::write(&target, file.content)?;
        written.push(target);
    }
    Ok(written)
}
