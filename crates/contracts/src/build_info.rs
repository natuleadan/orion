//! Compile-time build metadata carried as static strings.

#[cfg(feature = "alloc")]
use alloc::format;
#[cfg(feature = "alloc")]
use alloc::string::String;

/// Static build metadata for a binary or library build.
///
/// Values are compile-time constants so the struct can be shared
/// as `&'static` configuration. Use the [`crate::build_info!`] macro in
/// the *consumer* crate to read that crate's version; the
/// `ORION_GIT_SHA` environment variable is read at compile time
/// when the build sets it (for example CI), and stays `None`
/// otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BuildInfo {
    /// Package version of the capturing crate.
    pub version: &'static str,
    /// Git commit the build was produced from, when known at compile time.
    pub git_sha: Option<&'static str>,
    /// Declared minimum supported Rust version, or `"unknown"` when undeclared.
    pub rust_version: &'static str,
    /// Target triple the capturing crate was compiled for, or `"unknown"`.
    pub target: &'static str,
}

impl BuildInfo {
    /// Creates build metadata from explicit static parts.
    #[must_use]
    pub const fn new(
        version: &'static str,
        git_sha: Option<&'static str>,
        rust_version: &'static str,
        target: &'static str,
    ) -> Self {
        Self { version, git_sha, rust_version, target }
    }

    /// Creates build metadata from this crate's compile-time environment.
    ///
    /// Consumers that need their own package version should use
    /// the [`crate::build_info!`] macro instead, which expands at the
    /// call site with the caller's manifest values.
    #[must_use]
    pub const fn from_environment() -> Self {
        Self {
            version: env!("CARGO_PKG_VERSION"),
            git_sha: option_env!("ORION_GIT_SHA"),
            rust_version: match option_env!("CARGO_PKG_RUST_VERSION") {
                Some(version) => version,
                None => "unknown",
            },
            target: match option_env!("TARGET") {
                Some(target) => target,
                None => "unknown",
            },
        }
    }

    /// Renders the metadata as a JSON object string.
    #[cfg(feature = "alloc")]
    #[must_use]
    pub fn to_json(&self) -> String {
        let git_sha = self.git_sha.unwrap_or("unknown");
        format!(
            "{{\"version\":\"{}\",\"git_sha\":\"{}\",\"rust_version\":\"{}\",\"target\":\"{}\"}}",
            escape_json(self.version),
            escape_json(git_sha),
            escape_json(self.rust_version),
            escape_json(self.target),
        )
    }
}

#[cfg(feature = "alloc")]
fn escape_json(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            _ => out.push(ch),
        }
    }
    out
}

/// Captures [`BuildInfo`] for the crate that invokes the macro.
#[macro_export]
macro_rules! build_info {
    () => {
        $crate::BuildInfo::new(
            env!("CARGO_PKG_VERSION"),
            option_env!("ORION_GIT_SHA"),
            match option_env!("CARGO_PKG_RUST_VERSION") {
                Some(version) => version,
                None => "unknown",
            },
            match option_env!("TARGET") {
                Some(target) => target,
                None => "unknown",
            },
        )
    };
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::BuildInfo;

    #[test]
    fn environment_and_macro_agree_on_version() {
        let from_env = BuildInfo::from_environment();
        assert!(!from_env.version.is_empty(), "version read from the environment");
        let expanded = crate::build_info!();
        assert_eq!(expanded.version, from_env.version);
        let json = from_env.to_json();
        assert!(json.contains(&format!("\"version\":\"{}\"", from_env.version)), "{json}");
    }
}
