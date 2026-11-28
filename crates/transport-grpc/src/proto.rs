//! Deterministic `.proto` schema generation from [`SchemaDescriptor`].

use core::fmt::Write as _;

use orion_contracts::{PrimitiveKind, SchemaDescriptor, SchemaNode, Sensitivity};

/// Renders a deterministic `proto3` service and message definition for `schemas`.
pub fn render_proto_package(
    package: &str,
    service_name: &str,
    schemas: &[&SchemaDescriptor],
) -> String {
    let mut out = String::from("syntax = \"proto3\";\n\n");
    let _ = writeln!(out, "package {package};\n");
    for schema in schemas {
        let _ = writeln!(out, "message {} {{", schema.name);
        let mut field_num = 1_usize;
        for field in schema.fields {
            if matches!(field.sensitivity, Sensitivity::Secret) {
                continue;
            }
            let proto_ty = schema_node_to_proto(field.schema);
            let _ = writeln!(out, "  {proto_ty} {} = {field_num};", field.name);
            field_num += 1;
        }
        out.push_str("}\n\n");
    }
    let _ = writeln!(out, "service {service_name} {{");
    if let Some(first) = schemas.first() {
        let _ = writeln!(
            out,
            "  rpc Execute ({}) returns ({});",
            first.name, first.name
        );
    }
    out.push_str("}\n");
    out
}

fn schema_node_to_proto(node: &SchemaNode) -> &'static str {
    match *node {
        SchemaNode::Primitive(kind) => match kind {
            PrimitiveKind::Bool => "bool",
            PrimitiveKind::I32 => "int32",
            PrimitiveKind::I64 => "int64",
            PrimitiveKind::U32 => "uint32",
            PrimitiveKind::U64 => "uint64",
            PrimitiveKind::F64 => "double",
            PrimitiveKind::Bytes => "bytes",
            _ => "string",
        },
        SchemaNode::Option(inner) | SchemaNode::Patch(inner) => schema_node_to_proto(inner),
        SchemaNode::Sequence(_) => "bytes",
        _ => "string",
    }
}
