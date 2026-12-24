//! Code-first schema descriptors and `define_dto!` macro.

use crate::context::ProjectionRole;
use crate::validation::Constraint;

/// Primitive wire/schema type classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PrimitiveKind {
 /// Boolean value.
    Bool,
 /// Signed 32-bit integer.
    I32,
 /// Signed 64-bit integer.
    I64,
 /// Unsigned 32-bit integer.
    U32,
 /// Unsigned 64-bit integer.
    U64,
 /// IEEE 754 64-bit finite float.
    F64,
 /// UTF-8 string.
    Str,
 /// Raw byte sequence.
    Bytes,
 /// RFC 9562 UUID.
    Uuid,
 /// RFC 3339 Timestamp.
    Timestamp,
 /// Fixed-point Decimal.
    Decimal,
}

/// Neutral parameter conversion taxonomy shared by transport and `OpenAPI` layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ParamKind {
    /// Decimal integer conversion.
    ParseInt,
    /// Boolean literal conversion.
    ParseBool,
    /// UUID conversion.
    ParseUuid,
    /// Finite float conversion.
    ParseFloat,
    /// Empty-input fallback.
    DefaultValue,
    /// Whitespace trimming.
    Trim,
}

/// Field presence policy in DTO schemas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Presence {
 /// Field is required.
    Required,
 /// Field is optional (`Option<T>`).
    Optional,
 /// Field uses tri-state patch semantics (`Patch<T>`).
    Patch,
}

/// Data classification for projection and redaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum Sensitivity {
 /// Public or standard operational data.
    #[default]
    Normal,
 /// Personally identifiable information.
    Pii,
 /// Secret credential or token; never logged or projected.
    Secret,
}

/// Policy for handling unknown fields during decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum UnknownFieldsPolicy {
 /// Reject unknown fields with validation error (`422`).
    #[default]
    Reject,
 /// Silently ignore unknown fields.
    Ignore,
}

/// Recursive schema node describing a DTO or value type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SchemaNode {
 /// Scalar primitive type.
    Primitive(PrimitiveKind),
 /// Nullable/optional wrapper.
    Option(&'static SchemaNode),
 /// Tri-state patch wrapper.
    Patch(&'static SchemaNode),
 /// Homogeneous sequence.
    Sequence(&'static SchemaNode),
 /// Key-value map.
    Map(&'static SchemaNode, &'static SchemaNode),
 /// Named object with field descriptors.
    Object(&'static SchemaDescriptor),
 /// Tagged union / enum.
    Enum(&'static [VariantDescriptor]),
}

/// Metadata for a single DTO field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldDescriptor {
 /// Canonical wire/field name.
    pub name: &'static str,
 /// Optional previous-version alias (e.g. `v1` -> `v2`).
    pub alias: Option<&'static str>,
 /// Field schema node.
    pub schema: &'static SchemaNode,
 /// Presence requirement.
    pub presence: Presence,
 /// Sensitivity classification.
    pub sensitivity: Sensitivity,
 /// Declarative validation constraints.
    pub constraints: &'static [Constraint],
 /// Optional serialized default value.
    pub default_value: Option<&'static str>,
 /// Minimum [`ProjectionRole`] required to expose this field.
    pub min_role: ProjectionRole,
}

impl FieldDescriptor {
 /// Returns `true` if `role` is allowed to observe this field (secrets are never projected).
    #[must_use]
    pub const fn is_visible_to(&self, role: ProjectionRole) -> bool {
        if matches!(self.sensitivity, Sensitivity::Secret) {
            return false;
        }
        role_rank(role) >= role_rank(self.min_role)
    }
}

const fn role_rank(role: ProjectionRole) -> u8 {
    match role {
        ProjectionRole::Public => 0,
        ProjectionRole::Authenticated => 1,
        ProjectionRole::Operator => 2,
        ProjectionRole::Admin => 3,
    }
}

/// Metadata for a single enum variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VariantDescriptor {
 /// Variant discriminator name.
    pub name: &'static str,
 /// Optional payload schema.
    pub payload: Option<&'static SchemaNode>,
}

/// Static descriptor for a structured DTO type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemaDescriptor {
 /// Type name.
    pub name: &'static str,
 /// Unknown field handling policy.
    pub unknown_fields: UnknownFieldsPolicy,
 /// Ordered field descriptors.
    pub fields: &'static [FieldDescriptor],
}

/// Trait implemented by DTO types that expose a static [`SchemaDescriptor`].
pub trait DescribeSchema {
 /// Returns the static schema descriptor for this type.
    fn schema() -> &'static SchemaDescriptor;
}

/// Declares a DTO struct together with its static [`SchemaDescriptor`].
///
/// Each field accepts optional `alias` and `default_value` entries used by
/// compatibility gates when a v1 wire name or a v1 fallback must be preserved.
///
/// # Examples
///
/// ```
/// use orion_contracts::{define_dto, DescribeSchema, Presence, PrimitiveKind, SchemaNode, Sensitivity};
///
/// static COUNT: SchemaNode = SchemaNode::Primitive(PrimitiveKind::U64);
/// define_dto! {
///     pub struct CountDto {
///         pub count: u64 => {
///             schema: &COUNT,
///             presence: Presence::Required,
///             sensitivity: Sensitivity::Normal,
///             constraints: &[],
///             alias: "v1_count",
///             default_value: "0",
///         },
///     }
/// }
/// assert_eq!(CountDto::schema().fields[0].alias, Some("v1_count"));
/// assert_eq!(CountDto::schema().fields[0].default_value, Some("0"));
/// ```
#[macro_export]
macro_rules! define_dto {
    (
        $(#[$meta:meta])*
        $vis:vis struct $name:ident {
            $(
                $(#[$fmeta:meta])*
                $fvis:vis $field:ident : $fty:ty => {
                    schema: $fschema:expr,
                    presence: $fpresence:expr,
                    sensitivity: $fsensitivity:expr,
                    constraints: $fconstraints:expr
                    $(, alias: $falias:expr)?
                    $(, default_value: $fdefault:expr)?
                    $(,)?
                }
            ),* $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq)]
        #[expect(
            clippy::derive_partial_eq_without_eq,
            reason = "DTOs may hold f64 payloads, which cannot implement Eq"
        )]
        $vis struct $name {
            $(
                $(#[$fmeta])*
                $fvis $field: $fty,
            )*
        }

        impl $crate::schema::DescribeSchema for $name {
            fn schema() -> &'static $crate::schema::SchemaDescriptor {
                static FIELDS: &[$crate::schema::FieldDescriptor] = &[
                    $(
                        $crate::schema::FieldDescriptor {
                            name: stringify!($field),
                            alias: $crate::__define_dto_opt!($($falias)?),
                            schema: $fschema,
                            presence: $fpresence,
                            sensitivity: $fsensitivity,
                            constraints: $fconstraints,
                            default_value: $crate::__define_dto_opt!($($fdefault)?),
                            min_role: $crate::context::ProjectionRole::Public,
                        },
                    )*
                ];
                static DESCRIPTOR: $crate::schema::SchemaDescriptor = $crate::schema::SchemaDescriptor {
                    name: stringify!($name),
                    unknown_fields: $crate::schema::UnknownFieldsPolicy::Reject,
                    fields: FIELDS,
                };
                &DESCRIPTOR
            }
        }
    };
}

/// Internal option wrapper used by [`define_dto!`] for optional field entries.
#[doc(hidden)]
#[macro_export]
macro_rules! __define_dto_opt {
    () => { None };
    ($value:expr) => { Some($value) };
}
