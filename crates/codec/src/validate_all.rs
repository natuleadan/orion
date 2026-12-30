//! Multi-error JSON schema validation with error/byte budgets and `Secret` redaction (`#![no_std]` + `alloc`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use orion_contracts::schema::{Presence, SchemaDescriptor, Sensitivity, UnknownFieldsPolicy};

use crate::json::JsonValue;
use crate::validate::validate_json;

/// Bounds for multi-error validation collection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ValidationBudget {
    /// Maximum number of individual issues collected before stopping.
    pub max_errors: usize,
    /// Maximum cumulative byte size of collected issue paths and messages.
    pub max_bytes: usize,
}

impl Default for ValidationBudget {
    fn default() -> Self {
        Self { max_errors: 64, max_bytes: 16 * 1024 }
    }
}

/// Whether issue collection finished or stopped early due to [`ValidationBudget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BudgetStatus {
    /// Every field was inspected within budget.
    Complete,
    /// Collection stopped early because `max_errors` or `max_bytes` was reached.
    Truncated,
}

/// One schema validation violation at a field path.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ValidationIssue {
    /// Dotted field path (e.g. `"password"`).
    pub path: String,
    /// Stable machine-readable error code.
    pub code: &'static str,
    /// Sanitized diagnostic message (redacted for `Sensitivity::Secret` fields).
    pub message: String,
}

/// Bounded report of schema validation issues.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ValidationReport {
    /// Collected issues.
    pub issues: Vec<ValidationIssue>,
    /// Whether collection completed or hit the configured budget.
    pub status: BudgetStatus,
}

/// Validates every field of `value` against `schema`, collecting up to `budget` issues
/// and redacting any `Sensitivity::Secret` field details.
///
/// # Errors
///
/// Returns [`ValidationReport`] when one or more schema violations exist.
pub fn validate_json_all(
    value: &JsonValue,
    schema: &SchemaDescriptor,
    budget: ValidationBudget,
) -> Result<(), ValidationReport> {
    let mut issues = Vec::new();
    let mut used_bytes = 0_usize;
    let mut status = BudgetStatus::Complete;

    let JsonValue::Object(obj) = value else {
        push_issue(
            &mut issues,
            &mut used_bytes,
            &mut status,
            budget,
            String::from("$"),
            "EXPECTED_OBJECT",
            String::from("expected JSON object"),
        );
        return Err(ValidationReport { issues, status });
    };

    for field in schema.fields {
        let present = obj.get(field.name).or_else(|| field.alias.and_then(|a| obj.get(a)));
        match present {
            None if matches!(field.presence, Presence::Required) => {
                let msg = if matches!(field.sensitivity, Sensitivity::Secret) {
                    String::from("missing required <redacted> field")
                } else {
                    format!("missing required field '{}'", field.name)
                };
                if !push_issue(&mut issues, &mut used_bytes, &mut status, budget, String::from(field.name), "MISSING_FIELD", msg) {
                    break;
                }
            }
            Some(field_val) => {
                let single_schema = SchemaDescriptor {
                    name: schema.name,
                    unknown_fields: UnknownFieldsPolicy::Reject,
                    fields: core::slice::from_ref(field),
                };
                let mut single_obj = alloc::collections::BTreeMap::new();
                single_obj.insert(String::from(field.name), field_val.clone());
                if let Err(err) = validate_json(&JsonValue::Object(single_obj), &single_schema) {
                    let msg = if matches!(field.sensitivity, Sensitivity::Secret) {
                        String::from("invalid <redacted> value")
                    } else {
                        String::from(err.message())
                    };
                    if !push_issue(&mut issues, &mut used_bytes, &mut status, budget, String::from(field.name), "FIELD_INVALID", msg) {
                        break;
                    }
                }
            }
            None => {}
        }
    }

    if matches!(schema.unknown_fields, UnknownFieldsPolicy::Reject) && status == BudgetStatus::Complete {
        for key in obj.keys() {
            let known = schema
                .fields
                .iter()
                .any(|f| f.name == key.as_str() || f.alias == Some(key.as_str()));
            if !known
                && !push_issue(
                    &mut issues,
                    &mut used_bytes,
                    &mut status,
                    budget,
                    key.clone(),
                    "UNKNOWN_FIELD",
                    format!("unexpected field '{key}'"),
                )
            {
                break;
            }
        }
    }

    if issues.is_empty() && status == BudgetStatus::Complete {
        Ok(())
    } else {
        Err(ValidationReport { issues, status })
    }
}

fn push_issue(
    issues: &mut Vec<ValidationIssue>,
    used_bytes: &mut usize,
    status: &mut BudgetStatus,
    budget: ValidationBudget,
    path: String,
    code: &'static str,
    message: String,
) -> bool {
    let cost = path.len().saturating_add(message.len()).saturating_add(code.len());
    if issues.len() >= budget.max_errors || used_bytes.saturating_add(cost) > budget.max_bytes {
        *status = BudgetStatus::Truncated;
        return false;
    }
    *used_bytes = used_bytes.saturating_add(cost);
    issues.push(ValidationIssue { path, code, message });
    true
}

#[cfg(test)]
mod tests {
    use super::{BudgetStatus, ValidationBudget, validate_json_all};
    use crate::json::parse_json;
    use orion_contracts::schema::{
        FieldDescriptor, Presence, PrimitiveKind, SchemaDescriptor, SchemaNode, Sensitivity,
        UnknownFieldsPolicy,
    };
    use orion_contracts::ProjectionRole;

    static INT_NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::I64);
    static STR_NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);

    static LOGIN_SCHEMA: SchemaDescriptor = SchemaDescriptor {
        name: "Login",
        unknown_fields: UnknownFieldsPolicy::Reject,
        fields: &[
            FieldDescriptor {
                name: "age",
                alias: None,
                schema: &INT_NODE,
                presence: Presence::Required,
                default_value: None,
                sensitivity: Sensitivity::Normal,
                min_role: ProjectionRole::Public,
                constraints: &[],
            },
            FieldDescriptor {
                name: "secret_token",
                alias: None,
                schema: &STR_NODE,
                presence: Presence::Required,
                default_value: None,
                sensitivity: Sensitivity::Secret,
                min_role: ProjectionRole::Public,
                constraints: &[],
            },
        ],
    };

    #[test]
    fn collects_multiple_errors_redacts_secret_and_enforces_budget() {
        let val = parse_json(r#"{"age":"not-an-int","secret_token":12345,"extra":1}"#).expect("json");
        let report = validate_json_all(&val, &LOGIN_SCHEMA, ValidationBudget::default()).expect_err("must fail");
        assert_eq!(report.status, BudgetStatus::Complete);
        assert_eq!(report.issues.len(), 3);
        let secret_issue = report.issues.iter().find(|i| i.path == "secret_token").expect("secret issue");
        assert!(secret_issue.message.contains("<redacted>"));
        assert!(!secret_issue.message.contains("12345"));

        let capped = validate_json_all(&val, &LOGIN_SCHEMA, ValidationBudget { max_errors: 1, max_bytes: 1024 })
            .expect_err("capped fail");
        assert_eq!(capped.status, BudgetStatus::Truncated);
        assert_eq!(capped.issues.len(), 1);

        let tiny = validate_json_all(&val, &LOGIN_SCHEMA, ValidationBudget { max_errors: 8, max_bytes: 4 })
            .expect_err("truncated on first issue must still fail closed");
        assert_eq!(tiny.status, BudgetStatus::Truncated);
        assert_eq!(tiny.issues.len(), 0);
    }
}
