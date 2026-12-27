//! Dot-segment policy shared by static path resolution and listings.

use std::path::{Component, Path};

/// Policy for serving hidden path segments (leading `.`) from a static root.
///
/// # Examples
///
/// ```
/// use orion_server::{HiddenPathPolicy, StaticFilesConfig};
///
/// let config = StaticFilesConfig::new("/srv/www")
///     .with_hidden_path_policy(HiddenPathPolicy::DenyAll);
/// assert_eq!(config.hidden_path_policy(), HiddenPathPolicy::DenyAll);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum HiddenPathPolicy {
    /// Reject any segment starting with a dot.
    DenyAll,
    /// Permit `.well-known` solely as the first segment; reject dot-segments elsewhere.
    #[default]
    WellKnownOnly,
    /// Permit dot-segments at any depth.
    AllowAll,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SegmentPosition {
    First,
    Later,
}

impl HiddenPathPolicy {
    fn permits_segment(self, segment: &str, position: SegmentPosition) -> bool {
        match self {
            Self::DenyAll => !segment.starts_with('.'),
            Self::WellKnownOnly => {
                !segment.starts_with('.')
                    || (matches!(position, SegmentPosition::First) && segment == ".well-known")
            }
            Self::AllowAll => true,
        }
    }

    /// Checks decoded relative URI segments, skipping `.`/`..` traversal segments.
    pub(super) fn allows_decoded_path(self, decoded_rel: &str) -> bool {
        let mut index = 0_usize;
        for segment in decoded_rel.split('/').filter(|part| !part.is_empty()) {
            if segment == "." || segment == ".." {
                continue;
            }
            let position = if index == 0 { SegmentPosition::First } else { SegmentPosition::Later };
            if !self.permits_segment(segment, position) {
                return false;
            }
            index += 1;
        }
        true
    }

    /// Checks a canonicalized path relative to the canonical static root.
    pub(super) fn allows_relative_path(self, root: &Path, resolved: &Path) -> bool {
        let Ok(relative) = resolved.strip_prefix(root) else {
            return false;
        };
        let mut normal_index = 0_usize;
        for component in relative.components() {
            if let Component::Normal(name) = component {
                let Some(text) = name.to_str() else {
                    return false;
                };
                let position = if normal_index == 0 { SegmentPosition::First } else { SegmentPosition::Later };
                if !self.permits_segment(text, position) {
                    return false;
                }
                normal_index += 1;
            }
        }
        true
    }
}

/// What happens when no static candidate matches the request path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum StaticFallbackPolicy {
    /// Missing candidates stay `404` (default, unchanged).
    #[default]
    None,
    /// Serve the configured index file for missing candidates (SPA
    /// client-side routing). Hidden, traversal, and oversize outcomes
    /// never fall back.
    SpaIndex,
}

impl super::StaticFilesConfig {
    /// Sets the missing-candidate fallback (default `None`).
    #[must_use]
    pub const fn with_spa_fallback(mut self, fallback: StaticFallbackPolicy) -> Self {
        self.fallback = fallback;
        self
    }

    /// Returns the configured missing-candidate fallback.
    #[must_use]
    pub const fn fallback_policy(&self) -> StaticFallbackPolicy {
        self.fallback
    }
}
