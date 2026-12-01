//! Deterministic hexagonal domain module generator (`mod.rs`, `entity`, `dto`, `repository`, `service`, `controller`, `module`).

mod render;

use std::error::Error;
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

pub use render::{render_domain, render_domain_with_limit};

/// Recommended minimum lines per module file.
pub const TARGET_MIN_LINES: usize = 120;
/// Recommended maximum lines per module file.
pub const TARGET_MAX_LINES: usize = 320;
/// Warning threshold for module file line count.
pub const WARN_MAX_LINES: usize = 380;
/// Maximum allowed line count per generated file.
pub const MAX_GENERATED_LINES: usize = 500;

const RUST_KEYWORDS: &[&str] = &[
    "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum",
    "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move",
    "mut", "pub", "ref", "return", "self", "static", "struct", "super", "trait", "true", "type",
    "unsafe", "use", "where", "while",
];

/// Specification for generating a hexagonal domain module.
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
    /// Domain name is empty, a Rust keyword, or contains invalid characters.
    InvalidDomainName(String),
    /// Route prefix is empty, lacks leading `/`, or contains unsafe characters.
    InvalidRoutePrefix(String),
    /// Generated file exceeded [`MAX_GENERATED_LINES`].
    LineLimitExceeded {
        /// File name that exceeded the limit.
        file: &'static str,
        /// Observed line count.
        lines: usize,
    /// Ceiling that was exceeded.
        max: usize,
    },
    /// Target file already exists and overwrite is disabled.
    AlreadyExists(PathBuf),
    /// Filesystem I/O failure.
    Io(io::Error),
}

impl fmt::Display for GenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDomainName(name) => {
                write!(f, "invalid domain name '{name}': expected non-keyword [a-z][a-z0-9_]*")
            }
            Self::InvalidRoutePrefix(prefix) => {
                write!(f, "invalid route prefix '{prefix}': expected /[a-zA-Z0-9/_-]*")
            }
            Self::LineLimitExceeded { file, lines, max } => {
                write!(f, "generated file '{file}' has {lines} lines (max {max})")
            }
            Self::AlreadyExists(path) => {
                write!(f, "refusing to overwrite existing file: {}", path.display())
            }
            Self::Io(err) => write!(f, "generator I/O error: {err}"),
        }
    }
}

impl Error for GenError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for GenError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Validates that `name` is a safe non-keyword lowercase `snake_case` identifier.
///
/// # Errors
/// Returns [`GenError::InvalidDomainName`] if `name` is empty, a Rust keyword,
/// or contains non-ASCII/path characters.
pub fn validate_domain_name(name: &str) -> Result<(), GenError> {
    if RUST_KEYWORDS.contains(&name) {
        return Err(GenError::InvalidDomainName(name.to_owned()));
    }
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

/// Validates that `prefix` starts with `/` and contains only safe path characters (`[a-zA-Z0-9/_-]`).
///
/// # Errors
/// Returns [`GenError::InvalidRoutePrefix`] on empty, unprefixed, or unsafe strings.
pub fn validate_route_prefix(prefix: &str) -> Result<(), GenError> {
    if !prefix.starts_with('/') || prefix.contains("//") || prefix.contains("..") {
        return Err(GenError::InvalidRoutePrefix(prefix.to_owned()));
    }
    if !prefix
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-'))
    {
        return Err(GenError::InvalidRoutePrefix(prefix.to_owned()));
    }
    Ok(())
}

/// Writes the generated domain files (`mod.rs` + 6 layer files) into `output_dir/<domain>/`.
///
/// Fails without modifying any existing file if any target file already exists.
///
/// # Errors
/// Returns [`GenError`] on invalid domain name/prefix, existing target file, or I/O error.
pub fn generate_to_dir(spec: &DomainSpec, output_dir: &Path) -> Result<Vec<PathBuf>, GenError> {
    let files = render_domain(spec)?;
    let domain_dir = output_dir.join(&spec.name);

    fs::create_dir_all(&domain_dir)?;
    let mut written = Vec::with_capacity(files.len());
    for file in files {
        let target = domain_dir.join(file.file_name);
        let mut handle = match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
        {
            Ok(handle) => handle,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                return Err(GenError::AlreadyExists(target));
            }
            Err(error) => {
                cleanup_written(&written);
                return Err(GenError::Io(error));
            }
        };
        written.push(target);
        if let Err(error) = handle.write_all(file.content.as_bytes()) {
            cleanup_written(&written);
            return Err(GenError::Io(error));
        }
    }
    Ok(written)
}

fn cleanup_written(paths: &[PathBuf]) {
    for path in paths {
        let _ = fs::remove_file(path);
    }
}
