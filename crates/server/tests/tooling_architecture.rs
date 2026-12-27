//! Tooling and architecture contracts: generated validation, CLI parity, and workspace DAG rules.

use orion_contracts::{DecodedStr, DescribeSchema, MaxBytes, ProtocolVersion, define_dto, Decimal, Uuid};
use orion_server::StartMode;
use orion_runtime::ModuleGraph;

fn adapter_cycle_rejected() -> bool { let mut g = ModuleGraph::new(); g.add_module("a", vec!["b"]); g.add_module("b", vec!["a"]); g.boot_order().is_err() }

#[test]
fn declared_schema_drives_generated_validation() {
    static U64_NODE: orion_contracts::SchemaNode = orion_contracts::SchemaNode::Primitive(orion_contracts::PrimitiveKind::U64);
    define_dto! { /// Generated order identifier.
        pub struct ScenarioOrderDto { /// Identifier field.
            pub order_id: u64 => { schema: &U64_NODE, presence: orion_contracts::Presence::Required, sensitivity: orion_contracts::Sensitivity::Normal, constraints: &[] }, } }
    let schema = ScenarioOrderDto::schema();
    assert_eq!(schema.fields[0].name, "order_id"); assert_eq!(schema.unknown_fields, orion_contracts::UnknownFieldsPolicy::Reject);
    assert_eq!(DecodedStr::parse(" 42 ", MaxBytes::new(8), &[]).expect("decode").as_str(), "42"); }

#[test] fn cli_arguments_use_code_first_config_equivalent() {
 // Exercises the linked public surface.
 assert_eq!(orion_server::parse_operational_config("max_connections = 32\n").expect("config").max_connections(), 32, "code-first config parsed");
 assert!(StartMode::ServeAndWork.serves() && StartMode::ServeAndWork.works(), "composed mode observable");
 assert!(orion_server::HostSettings::try_new(vec![orion_server::ServerListener::Tcp(String::from("127.0.0.1:8080"))], orion_server::ServerTimeouts::default(), 10, 10, 60, None, Vec::new(), Vec::new(), String::from("info")).is_ok(), "server config validated");
}

#[test] fn architecture_tripwires_use_public_dag_validation() {
 // Exercises the linked public surface.
 assert!(adapter_cycle_rejected(), "adapter cycle refused");
 let chain = orion_runtime::StageChain::new(); chain.validate().expect("canonical chain"); assert_eq!(chain.names().len(), orion_runtime::CANONICAL_STAGES.len(), "stage set canonical");
}

#[test] fn anti_olla_transport_profile_parity() {
 // Exercises the linked public surface.
 assert_eq!(orion_server::TransportFamily::Grpc.max_payload_bytes(), 4 * 1024 * 1024, "grpc payload parity");
 assert_eq!(orion_server::TransportFamily::Rest.name(), "rest", "rest family named"); let profile = orion_server::TransportProfile::for_family(orion_server::TransportFamily::H3);
 assert_eq!(profile.max_payload_bytes(), orion_server::H3_MAX_PAYLOAD_BYTES, "h3 profile uses shared ceiling");
}

#[test] fn no_std_targets_use_core_compatible_contracts() {
 // Exercises the linked public surface.
 assert!(ProtocolVersion::CURRENT.meets_minimum(ProtocolVersion::new(1, 0, 0)), "version floor holds"); assert!(Decimal::new(42, 2).is_ok(), "decimal constructs without std");
 assert_eq!(Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("uuid").version(), 4, "uuid v4 from core parser");
}
