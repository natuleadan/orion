//! Executable v1-to-v2 compatibility assertion for `define_dto!` slots.

use orion_contracts::{define_dto, DescribeSchema, Presence, PrimitiveKind, SchemaNode, Sensitivity};

static COUNT: SchemaNode = SchemaNode::Primitive(PrimitiveKind::U64);

define_dto! {
    /// DTO used to assert compatibility slots at runtime.
    pub struct CountDto {
        /// Count field carrying the v1 alias and default.
        pub count: u64 => {
            schema: &COUNT,
            presence: Presence::Required,
            sensitivity: Sensitivity::Normal,
            constraints: &[],
            alias: "legacy_count",
            default_value: "0",
        },
    }
}

#[test]
fn macro_forwards_alias_and_default_to_the_descriptor() {
    let fields = CountDto::schema().fields;
    assert_eq!(fields[0].alias, Some("legacy_count"), "v1 alias preserved");
    assert_eq!(fields[0].default_value, Some("0"), "v1 default preserved");
}
