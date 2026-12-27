//! Production wire-gateway conductor.
//!
//! Re-exports the [`WireGateway`] multiplexer and adds the REST side of the
//! bridge: plain JSON bodies translate to wire TLV through the code-first
//! schema, so REST and gRPC share one contract.

pub use orion_transport_grpc::{
    GatewayOperation, GrpcStatus, WireGateway, translate_json_to_tlv, translate_tlv_to_json,
};

/// Translates a REST JSON body into wire TLV for `schema`.
///
/// Thin, auditable alias over [`translate_json_to_tlv`] marking the REST
/// entry point of the gateway.
///
/// # Errors
///
/// Returns [`GrpcStatus`] when the JSON is malformed or violates the schema.
pub fn gateway_rest_to_tlv(json: &[u8], schema: &orion_contracts::SchemaDescriptor) -> Result<Vec<u8>, GrpcStatus> {
    translate_json_to_tlv(json, schema)
}

/// Translates wire TLV into a REST JSON body for `schema`.
///
/// Thin, auditable alias over [`translate_tlv_to_json`] marking the REST
/// exit point of the gateway.
///
/// # Errors
///
/// Returns [`GrpcStatus`] when the TLV is malformed or violates the schema.
pub fn gateway_tlv_to_rest(tlv: &[u8], schema: &orion_contracts::SchemaDescriptor) -> Result<Vec<u8>, GrpcStatus> {
    translate_tlv_to_json(tlv, schema)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rest_side_roundtrips_through_shared_schema() {
        use orion_contracts::{FieldDescriptor, Presence, PrimitiveKind, SchemaDescriptor, SchemaNode, Sensitivity, ProjectionRole, UnknownFieldsPolicy};
        static STR: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
        static FIELDS: [FieldDescriptor; 1] = [FieldDescriptor {
            name: "msg",
            alias: None,
            schema: &STR,
            presence: Presence::Required,
            sensitivity: Sensitivity::Normal,
            constraints: &[],
            default_value: None,
            min_role: ProjectionRole::Public,
        }];
        static SCHEMA: SchemaDescriptor = SchemaDescriptor {
            name: "Ping",
            unknown_fields: UnknownFieldsPolicy::Reject,
            fields: &FIELDS,
        };
        let tlv = gateway_rest_to_tlv(br#"{"msg":"hi"}"#, &SCHEMA).expect("json->tlv");
        let json = gateway_tlv_to_rest(&tlv, &SCHEMA).expect("tlv->json");
        assert_eq!(json, br#"{"msg":"hi"}"#.to_vec());
    }
}
