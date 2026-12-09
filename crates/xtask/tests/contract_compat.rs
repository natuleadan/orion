//! Deterministic v1 to v2 schema compatibility gate.

const SCHEMA: &str = include_str!("../../contracts/src/schema.rs");
const V1_SUITE: &str = include_str!("../../contracts/tests/contracts_properties.rs");

#[derive(Debug, Clone, Copy)]
struct SourceField {
    name: &'static str,
    alias: Option<&'static str>,
    default_value: Option<&'static str>,
}

#[derive(Debug, Clone, Copy)]
struct TargetField {
    name: &'static str,
    required: bool,
    default_value: Option<&'static str>,
}

/// Resolves v2 targets through canonical names, v1 aliases and declared defaults.
fn reconcile(
    sources: &[SourceField],
    targets: &[TargetField],
) -> Result<Vec<(&'static str, Option<&'static str>)>, &'static str> {
    targets
        .iter()
        .map(|target| {
            let source = sources
                .iter()
                .find(|source| source.name == target.name || source.alias == Some(target.name));
            match source {
                Some(found) => Ok((target.name, found.default_value.or(target.default_value))),
                None if target.required && target.default_value.is_none() => {
                    Err("required v2 field has no v1 source or default")
                }
                None => Ok((target.name, target.default_value)),
            }
        })
        .collect()
}

#[test]
fn define_dto_forwards_alias_and_default_to_the_descriptor() {
    assert!(
        SCHEMA.contains("$(, alias: $falias:expr)?"),
        "define_dto must accept an alias arm"
    );
    assert!(
        SCHEMA.contains("$(, default_value: $fdefault:expr)?"),
        "define_dto must accept a default_value arm"
    );
    assert!(
        SCHEMA.contains("alias: $crate::__define_dto_opt!($($falias)?)"),
        "alias must reach FieldDescriptor instead of a hardcoded None"
    );
    assert!(
        SCHEMA.contains("default_value: $crate::__define_dto_opt!($($fdefault)?)"),
        "default_value must reach FieldDescriptor instead of a hardcoded None"
    );
    assert!(
        SCHEMA.contains("pub alias: Option<&'static str>"),
        "FieldDescriptor must keep its typed alias slot"
    );
    assert!(
        SCHEMA.contains("pub default_value: Option<&'static str>"),
        "FieldDescriptor must keep its typed default slot"
    );
    assert!(
        SCHEMA.contains("Some(\"legacy_count\")"),
        "observable doc test must assert the alias"
    );
    assert!(
        SCHEMA.contains("Some(\"0\")"),
        "observable doc test must assert the default"
    );
    assert!(
        V1_SUITE.contains("constraints: &[],"),
        "legacy define_dto invocation must remain valid"
    );
}

#[test]
fn v1_to_v2_gate_resolves_alias_and_default_deterministically() {
    let v1 = [
        SourceField {
            name: "legacy_count",
            alias: Some("count"),
            default_value: None,
        },
        SourceField {
            name: "mode",
            alias: None,
            default_value: Some("strict"),
        },
    ];
    let v2 = [
        TargetField {
            name: "count",
            required: true,
            default_value: None,
        },
        TargetField {
            name: "mode",
            required: true,
            default_value: None,
        },
        TargetField {
            name: "region",
            required: false,
            default_value: Some("global"),
        },
    ];
    let expected = vec![("count", None), ("mode", Some("strict")), ("region", Some("global"))];

    assert_eq!(reconcile(&v1, &v2), Ok(expected.clone()));
    assert_eq!(reconcile(&v1, &v2), Ok(expected), "gate must be repeatable");
}

#[test]
fn v1_to_v2_gate_rejects_an_unmapped_required_field() {
    let targets = [TargetField {
        name: "tenant",
        required: true,
        default_value: None,
    }];
    assert_eq!(
        reconcile(&[], &targets),
        Err("required v2 field has no v1 source or default")
    );
}
