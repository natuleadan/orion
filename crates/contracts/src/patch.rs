//! Algebraic tri-state patch type for partial updates.

/// Represents a field in a partial update payload.
///
/// Unlike `Option<Option<T>>`, `Patch<T>` makes the three states explicit:
/// `Absent` (leave unchanged), `Null` (explicitly clear), and `Value(T)`
/// (set to a new value).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[expect(clippy::exhaustive_enums, reason = "closed algebraic domain type")]
pub enum Patch<T> {
    /// Field was omitted from the update; keep the existing value.
    #[default]
    Absent,
    /// Field was explicitly set to null/cleared.
    Null,
    /// Field was provided with a concrete value.
    Value(T),
}

impl<T> Patch<T> {
    /// Returns `true` if the patch is [`Patch::Absent`].
    pub const fn is_absent(&self) -> bool {
        matches!(self, Self::Absent)
    }

    /// Returns `true` if the patch is [`Patch::Null`].
    pub const fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    /// Returns `true` if the patch is [`Patch::Value`].
    pub const fn is_value(&self) -> bool {
        matches!(self, Self::Value(_))
    }

    /// Converts from `&Patch<T>` to `Patch<&T>`.
    pub const fn as_ref(&self) -> Patch<&T> {
        match self {
            Self::Absent => Patch::Absent,
            Self::Null => Patch::Null,
            Self::Value(v) => Patch::Value(v),
        }
    }

    /// Maps a `Patch<T>` to `Patch<U>` by applying a function to a contained value.
    pub fn map<U, F>(self, f: F) -> Patch<U>
    where
        F: FnOnce(T) -> U,
    {
        match self {
            Self::Absent => Patch::Absent,
            Self::Null => Patch::Null,
            Self::Value(v) => Patch::Value(f(v)),
        }
    }

    /// Maps a `Patch<T>` to `Result<Patch<U>, E>` by applying a fallible function.
    ///
    /// # Errors
    ///
    /// Returns the error produced by `f` when `self` is [`Patch::Value`].
    pub fn try_map<U, E, F>(self, f: F) -> Result<Patch<U>, E>
    where
        F: FnOnce(T) -> Result<U, E>,
    {
        match self {
            Self::Absent => Ok(Patch::Absent),
            Self::Null => Ok(Patch::Null),
            Self::Value(v) => f(v).map(Patch::Value),
        }
    }

    /// Applies this patch onto an existing `Option<T>` target.
    pub fn apply_to(self, target: &mut Option<T>) {
        match self {
            Self::Absent => {}
            Self::Null => *target = None,
            Self::Value(v) => *target = Some(v),
        }
    }

    /// Converts `Patch<T>` into `Option<Option<T>>`.
    pub fn into_nested_option(self) -> Option<Option<T>> {
        match self {
            Self::Absent => None,
            Self::Null => Some(None),
            Self::Value(v) => Some(Some(v)),
        }
    }
}

impl<T> From<Option<T>> for Patch<T> {
    fn from(value: Option<T>) -> Self {
        match value {
            Some(v) => Self::Value(v),
            None => Self::Null,
        }
    }
}
