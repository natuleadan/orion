#![allow(missing_docs, reason = "integration test")]

use orion_contracts::{
    FieldDescriptor, Presence, PrimitiveKind, ProjectionRole, SchemaDescriptor, SchemaNode,
    Sensitivity, UnknownFieldsPolicy,
};
use orion_data::{
    CrudPolicy, DialectMarker, DriverPort as _, FilterOp, InMemoryDriver, MAX_QUERY_LIMIT,
    QuerySpec, TableContract,
};

static STR_NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
static ORDER_FIELDS: [FieldDescriptor; 2] = [
    FieldDescriptor {
        name: "order_id",
        alias: None,
        schema: &STR_NODE,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
    FieldDescriptor {
        name: "user_i_d",
        alias: None,
        schema: &STR_NODE,
        presence: Presence::Optional,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
];
static ORDERS_SCHEMA: SchemaDescriptor = SchemaDescriptor {
    name: "orders",
    unknown_fields: UnknownFieldsPolicy::Reject,
    fields: &ORDER_FIELDS,
};

fn sample_table() -> TableContract {
    TableContract {
        table_name: "orders".to_owned(),
        schema: SchemaNode::Object(&ORDERS_SCHEMA),
        allowed_columns: vec!["order_id".to_owned(), "user_i_d".to_owned()],
        soft_delete: true,
        audit_log: true,
        crud_policy: CrudPolicy::all(),
    }
}

#[cfg(feature = "crypto")]
#[test]
fn cursor_hmac_rejects_tampering_uppercase_hex_oversize_and_wrong_key() {
    use orion_data::{CursorRequest, sign_cursor, verify_cursor};

    let key = b"cursor-signing-key-v1";
    let token = sign_cursor(key, b"offset=42");
    assert_eq!(verify_cursor(key, &token).expect("valid token"), b"offset=42");

    let mut tampered_bytes = token.clone().into_bytes();
    let last_idx = tampered_bytes.len() - 1;
    tampered_bytes[last_idx] = if tampered_bytes[last_idx] == b'0' { b'1' } else { b'0' };
    let tampered = String::from_utf8(tampered_bytes).expect("utf8");
    let err = verify_cursor(key, &tampered).expect_err("tampered MAC must fail");
    assert_eq!(err.code(), "ORION_DATA_CURSOR_TAMPERED");

    let upper = token.to_ascii_uppercase();
    let upper_err = verify_cursor(key, &upper).expect_err("uppercase hex must fail");
    assert_eq!(upper_err.code(), "ORION_DATA_CURSOR_INVALID");

    let wrong_key_err =
        verify_cursor(b"wrong-key", &token).expect_err("wrong key must fail");
    assert_eq!(wrong_key_err.code(), "ORION_DATA_CURSOR_TAMPERED");

    let oversized = format!("{}.{}", "aa".repeat(2_050), "bb".repeat(32));
    let oversize_err =
        verify_cursor(key, &oversized).expect_err("oversized cursor must fail");
    assert_eq!(oversize_err.code(), "ORION_DATA_CURSOR_INVALID");

    let req = CursorRequest::new(MAX_QUERY_LIMIT + 500, Some(token));
    assert_eq!(req.effective_limit(), MAX_QUERY_LIMIT);
}

#[test]
fn camel_case_filter_rejects_sql_injection_and_normalizes_acronyms() {
    let table = sample_table();
    let mut spec = QuerySpec::new(25, 0);

    for hostile in [
        "orderId; DROP TABLE orders--",
        "orderId' OR '1'='1",
        "1=1",
        "orders.orderId",
        "",
    ] {
        assert!(
            spec.add_camel_filter(&table, hostile, FilterOp::Eq, "x").is_err(),
            "hostile filter key `{hostile}` must be rejected"
        );
    }

    assert!(
        spec.add_camel_filter(&table, "userID", FilterOp::Eq, "u-7").is_ok(),
        "acronym normalization maps userID -> user_i_d"
    );
}

#[test]
fn dialect_markers_and_in_memory_driver_capability_are_observable() {
    let driver = InMemoryDriver::new();
    assert_eq!(driver.driver_name(), "in-memory");
    assert_eq!(driver.dialect_marker(), DialectMarker::Question);
    assert_ne!(DialectMarker::Question, DialectMarker::Numbered);
    assert_ne!(DialectMarker::Numbered, DialectMarker::Named);
}
