//! Joint HTTP, security, error-code and schema assertions for harness responses.

use orion_contracts::{
    DomainError, ErrorKind, Presence, ProjectionRole, SchemaDescriptor, Sensitivity,
    UnknownFieldsPolicy,
};

use super::HarnessResponse;

fn contract_error(code: &'static str, message: &'static str) -> DomainError {
    DomainError::new(ErrorKind::InvalidInput, code, message)
}

/// Expected response shape for [`HarnessResponse::assert_contract`].
#[derive(Debug, Clone, Copy)]
pub struct ContractExpectation<'a> {
    /// Expected HTTP status code.
    pub status: u16,
    /// Expected bare media type for the response payload.
    pub content_type: &'a str,
    /// Role used to evaluate field visibility.
    pub role: ProjectionRole,
    /// Expected machine-readable error code, if any.
    pub code: Option<&'a str>,
    /// Schema whose fields must be present and visible.
    pub schema: &'a SchemaDescriptor,
    /// Headers that must never appear in the response.
    pub forbidden_headers: &'a [&'a str],
}

impl<'a> ContractExpectation<'a> {
    /// Creates an expectation for `status`, `content_type`, `role` and `schema`.
    #[must_use]
    pub const fn new(
        status: u16,
        content_type: &'a str,
        role: ProjectionRole,
        schema: &'a SchemaDescriptor,
    ) -> Self {
        Self {
            status,
            content_type,
            role,
            code: None,
            schema,
            forbidden_headers: &[],
        }
    }

    /// Requires a specific machine-readable error code.
    #[must_use]
    pub const fn with_code(mut self, code: &'a str) -> Self {
        self.code = Some(code);
        self
    }

    /// Requires the listed headers to be absent.
    #[must_use]
    pub const fn with_forbidden_headers(mut self, headers: &'a [&'a str]) -> Self {
        self.forbidden_headers = headers;
        self
    }
}

impl HarnessResponse {
    /// Checks status, media type, header safety, code and schema in one pass.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`InvalidInput`) on the first violated contract
    /// clause, with a stable code identifying that clause.
    pub fn assert_contract(&self, expected: &ContractExpectation<'_>) -> Result<(), DomainError> {
        if self.status != expected.status {
            return Err(contract_error(
                "HARNESS_CONTRACT_STATUS",
                "response status differs from contract",
            ));
        }
        let actual = self.headers.get("content-type").map(String::as_str).unwrap_or_default();
        let media = actual.split(';').next().unwrap_or_default().trim();
        if !media.eq_ignore_ascii_case(expected.content_type) {
            return Err(contract_error(
                "HARNESS_CONTRACT_CONTENT_TYPE",
                "response content-type differs from contract",
            ));
        }
        for name in expected.forbidden_headers {
            self.assert_header_absent(name)?;
        }
        let body = std::str::from_utf8(&self.body).map_err(|_error| {
            contract_error("HARNESS_CONTRACT_BODY", "response body is not valid utf-8")
        })?;
        let keys = json_object_keys(body);
        for field in expected.schema.fields {
            let hidden = field.sensitivity == Sensitivity::Secret || field.min_role > expected.role;
            if hidden && keys.contains(&field.name) {
                return Err(contract_error(
                    "HARNESS_CONTRACT_SECURITY",
                    "hidden schema field leaked in response",
                ));
            }
        }
        if let Some(code) = expected.code
            && self.headers.get("x-error-code").map(String::as_str) != Some(code)
            && !body.contains(code)
        {
            return Err(contract_error(
                "HARNESS_CONTRACT_CODE",
                "response error code differs from contract",
            ));
        }
        for field in expected.schema.fields {
            if field.presence == Presence::Required && !keys.contains(&field.name) {
                return Err(contract_error(
                    "HARNESS_CONTRACT_SCHEMA",
                    "required schema field is missing",
                ));
            }
        }
        if expected.schema.unknown_fields == UnknownFieldsPolicy::Reject
            && keys.iter().any(|key| {
                !expected.schema.fields.iter().any(|field| field.name == *key)
            })
        {
            return Err(contract_error(
                "HARNESS_CONTRACT_SCHEMA",
                "unknown schema field in response",
            ));
        }
        Ok(())
    }
}

fn json_object_keys(body: &str) -> Vec<&str> {
    let bytes = body.as_bytes();
    let mut keys = Vec::new();
    let mut cursor = 0_usize;
    while cursor < bytes.len() {
        if bytes[cursor] != b'"' {
            cursor += 1;
            continue;
        }
        let start = cursor + 1;
        cursor += 1;
        let mut escaped = false;
        while cursor < bytes.len() {
            if escaped {
                escaped = false;
            } else if bytes[cursor] == b'\\' {
                escaped = true;
            } else if bytes[cursor] == b'"' {
                break;
            }
            cursor += 1;
        }
        if cursor >= bytes.len() {
            break;
        }
        let token = &body[start..cursor];
        cursor += 1;
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if bytes.get(cursor) == Some(&b':') {
            keys.push(token);
        }
    }
    keys
}

#[cfg(test)]
mod tests {
    use super::*;
    use orion_contracts::{PrimitiveKind, SchemaNode};
    use std::collections::BTreeMap;

    static TEXT: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
    static FIELDS: &[orion_contracts::FieldDescriptor] = &[
        orion_contracts::FieldDescriptor {
            name: "id",
            alias: None,
            schema: &TEXT,
            presence: Presence::Required,
            sensitivity: Sensitivity::Normal,
            constraints: &[],
            default_value: None,
            min_role: ProjectionRole::Public,
        },
        orion_contracts::FieldDescriptor {
            name: "token",
            alias: None,
            schema: &TEXT,
            presence: Presence::Optional,
            sensitivity: Sensitivity::Secret,
            constraints: &[],
            default_value: None,
            min_role: ProjectionRole::Public,
        },
    ];
    static SCHEMA: SchemaDescriptor = SchemaDescriptor {
        name: "Order",
        unknown_fields: UnknownFieldsPolicy::Reject,
        fields: FIELDS,
    };
    static FORBIDDEN: &[&str] = &["x-internal-stack"];

    fn response(body: &[u8]) -> HarnessResponse {
        let mut headers = BTreeMap::new();
        headers.insert(String::from("content-type"), String::from("application/json; charset=utf-8"));
        HarnessResponse {
            status: 200,
            headers,
            body: body.to_vec(),
        }
    }

    #[test]
    fn contract_accepts_a_conforming_response() {
        let expectation = ContractExpectation::new(200, "application/json", ProjectionRole::Public, &SCHEMA)
            .with_forbidden_headers(FORBIDDEN);
        response(br#"{"id":"1"}"#)
            .assert_contract(&expectation)
            .expect("conforming response");
    }

    #[test]
    fn contract_rejects_each_violation_with_a_stable_code() {
        let expectation = ContractExpectation::new(200, "application/json", ProjectionRole::Public, &SCHEMA)
            .with_forbidden_headers(FORBIDDEN);
        let mut bad_status = response(br#"{"id":"1"}"#);
        bad_status.status = 201;
        assert_eq!(
            bad_status.assert_contract(&expectation).unwrap_err().code(),
            "HARNESS_CONTRACT_STATUS"
        );

        let mut bad_type = response(br#"{"id":"1"}"#);
        bad_type.headers.insert(String::from("content-type"), String::from("text/html"));
        assert_eq!(
            bad_type.assert_contract(&expectation).unwrap_err().code(),
            "HARNESS_CONTRACT_CONTENT_TYPE"
        );

        let leaked = response(br#"{"id":"1","token":"secret"}"#);
        assert_eq!(
            leaked.assert_contract(&expectation).unwrap_err().code(),
            "HARNESS_CONTRACT_SECURITY"
        );

        let extra = response(br#"{"id":"1","surprise":true}"#);
        assert_eq!(
            extra.assert_contract(&expectation).unwrap_err().code(),
            "HARNESS_CONTRACT_SCHEMA"
        );

        let missing = response(br"{}");
        assert_eq!(
            missing.assert_contract(&expectation).unwrap_err().code(),
            "HARNESS_CONTRACT_SCHEMA"
        );

        let mut bad_header = response(br#"{"id":"1"}"#);
        bad_header
            .headers
            .insert(String::from("x-internal-stack"), String::from("trace"));
        assert_eq!(
            bad_header.assert_contract(&expectation).unwrap_err().code(),
            "HARNESS_HEADER_PRESENT"
        );
    }

    #[test]
    fn contract_checks_the_error_code_when_requested() {
        let expectation = ContractExpectation::new(200, "application/json", ProjectionRole::Public, &SCHEMA)
            .with_code("ORDER_MISSING");
        let mut response = response(br#"{"id":"1"}"#);
        assert_eq!(
            response.assert_contract(&expectation).unwrap_err().code(),
            "HARNESS_CONTRACT_CODE"
        );
        response.headers.insert(String::from("x-error-code"), String::from("ORDER_MISSING"));
        response.assert_contract(&expectation).expect("code via header");
    }
}
