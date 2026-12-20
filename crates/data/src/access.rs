//! Bounded pagination, full CRUD guards and physical row removal helpers.

use alloc::vec::Vec;

use orion_contracts::{CallContext, DomainError, ErrorKind, ProjectionRole};

use crate::cursor::{CursorRequest, verify_cursor};
use crate::query::{CrudOperation, CrudPolicy, QuerySpec};

fn invalid_cursor() -> DomainError {
    DomainError::new(
        ErrorKind::InvalidInput,
        "ORION_DATA_CURSOR_INVALID",
        "cursor payload must be eight bytes",
    )
}

/// Builds a bounded [`QuerySpec`] from an optional HMAC-authenticated cursor.
///
/// A missing cursor yields offset zero without verification; a present
/// cursor carries either eight little-endian offset bytes (v1) or a
/// versioned 17-byte keyset payload (v2).
///
/// # Errors
///
/// Returns [`DomainError`] when the cursor MAC or its payload is invalid.
///
/// # Examples
///
/// ```
/// use orion_data::{CursorRequest, resolve_page};
///
/// if let Ok(spec) = resolve_page(&CursorRequest::new(10, None), b"key") {
///     assert_eq!(spec.effective_offset(), 0);
/// }
/// ```
pub fn resolve_page(request: &CursorRequest, key: &[u8]) -> Result<QuerySpec, DomainError> {
    let spec = match request.cursor.as_deref() {
        None => QuerySpec::new(request.effective_limit(), 0),
        Some(token) => {
            let payload = verify_cursor(key, token)?;
            if payload.len() == 17 && payload.first() == Some(&2) {
                let created: [u8; 8] = payload[1..9]
                    .try_into()
                    .map_err(|_err| invalid_cursor())?;
                let id: [u8; 8] = payload[9..17]
                    .try_into()
                    .map_err(|_err| invalid_cursor())?;
                let mut keyset_spec = QuerySpec::new(request.effective_limit(), 0);
                keyset_spec.keyset_after = Some(orion_contracts::KeysetCursor::new(
                    u64::from_le_bytes(created),
                    u64::from_le_bytes(id),
                ));
                keyset_spec
            } else {
                let bytes: [u8; 8] = payload
                    .as_slice()
                    .try_into()
                    .map_err(|_err| invalid_cursor())?;
                QuerySpec::new(request.effective_limit(), u64::from_le_bytes(bytes))
            }
        }
    };
    Ok(spec)
}

/// Checks that every CRUD operation is enabled by `policy`.
///
/// Delegates to [`CrudPolicy::ensure_allowed`] without reimplementing bits.
///
/// # Errors
///
/// Returns [`DomainError`] (`MethodNotAllowed`) for the first disabled verb.
///
/// # Examples
///
/// ```
/// use orion_data::{CrudOperation, CrudPolicy, assert_crud_operations};
///
/// let policy = CrudPolicy::all();
/// assert!(assert_crud_operations(&policy).is_ok());
/// let read_only = CrudPolicy::from_operations(&[CrudOperation::Read]);
/// assert!(assert_crud_operations(&read_only).is_err());
/// ```
pub fn assert_crud_operations(policy: &CrudPolicy) -> Result<(), DomainError> {
    for operation in [
        CrudOperation::Create,
        CrudOperation::Read,
        CrudOperation::Update,
        CrudOperation::Delete,
    ] {
        policy.ensure_allowed(operation)?;
    }
    Ok(())
}

/// Physically removes the row with `id`, returning whether it existed.
///
/// This is distinct from soft deletion, which only marks `deleted_at`.
///
/// # Examples
///
/// ```
/// use orion_data::purge_by_id;
///
/// let mut rows = vec![(1_u64, "a"), (2, "b")];
/// assert!(purge_by_id(&mut rows, 1));
/// assert_eq!(rows.len(), 1);
/// ```
#[must_use]
pub fn purge_by_id<T>(rows: &mut Vec<(u64, T)>, id: u64) -> bool {
    let Some(position) = rows.iter().position(|(key, _)| *key == id) else {
        return false;
    };
    rows.remove(position);
    true
}

/// Audit token recorded after an administrator physically purges a row.
pub const PURGE_AUDIT_ADMIN: &str = "physical_purge:admin";

/// Physically removes the row with `id` only when the caller is an administrator.
///
/// Non-admin callers receive a `Forbidden` error and the rows stay untouched.
///
/// # Errors
///
/// Returns [`DomainError`] with kind `Forbidden` for non-admin callers, or
/// `NotFound` when no row with `id` exists.
///
/// # Examples
///
/// ```
/// use orion_contracts::{
///     CallContext, CancellationToken, CorrelationId, ProjectionRole, ReadConsistency, TenantScope,
///     Uuid,
/// };
/// use orion_data::access::purge_by_id_admin;
///
/// let ctx = CallContext::new(
///     TenantScope::Global,
///     CorrelationId::new(Uuid::from_bytes([1; 16])),
///     CancellationToken::new(),
///     ReadConsistency::Primary,
///     ProjectionRole::Admin,
/// );
/// let mut rows = vec![(1_u64, "a"), (2, "b")];
/// assert_eq!(purge_by_id_admin(&ctx, &mut rows, 1)?, "physical_purge:admin");
/// assert_eq!(rows, vec![(2, "b")]);
/// # Ok::<(), orion_contracts::DomainError>(())
/// ```
pub fn purge_by_id_admin<T>(
    ctx: &CallContext,
    rows: &mut Vec<(u64, T)>,
    id: u64,
) -> Result<&'static str, DomainError> {
    if ctx.role() != ProjectionRole::Admin {
        return Err(DomainError::new(
            ErrorKind::Forbidden,
            "ORION_DATA_PURGE_FORBIDDEN",
            "physical purge requires admin role",
        ));
    }
    if !purge_by_id(rows, id) {
        return Err(DomainError::new(
            ErrorKind::NotFound,
            "ORION_DATA_NOT_FOUND",
            "no matching row to purge",
        ));
    }
    Ok(PURGE_AUDIT_ADMIN)
}

#[cfg(test)]
mod tests {
    use crate::{sign_cursor, verify_cursor};

    use super::*;
    use alloc::vec;

    #[test]
    fn page_resolves_a_signed_offset() {
        let key = b"pagination-key";
        let token = sign_cursor(key, &42_u64.to_le_bytes());
        let request = CursorRequest::new(9_999, Some(token));
        let spec = resolve_page(&request, key).expect("valid cursor");
        assert_eq!(spec.effective_offset(), 42);
        assert!(spec.effective_limit() <= crate::query::MAX_QUERY_LIMIT);
        assert_eq!(resolve_page(&CursorRequest::new(3, None), key).expect("no cursor").effective_offset(), 0);
    }

    #[test]
    fn malformed_cursor_payload_is_rejected() {
        let key = b"pagination-key";
        let short = sign_cursor(key, &[0_u8; 7]);
        assert_eq!(
            resolve_page(&CursorRequest::new(3, Some(short)), key).unwrap_err(),
            invalid_cursor()
        );
        let tampered = sign_cursor(key, &7_u64.to_le_bytes());
        assert_eq!(
            verify_cursor(b"other-key", &tampered).unwrap_err().code(),
            "ORION_DATA_CURSOR_TAMPERED"
        );
    }

    #[test]
    fn all_crud_verbs_are_checked() {
        assert!(assert_crud_operations(&CrudPolicy::all()).is_ok());
        let read_only = CrudPolicy::from_operations(&[CrudOperation::Read]);
        assert_eq!(
            assert_crud_operations(&read_only).unwrap_err().code(),
            "ORION_DATA_METHOD_DISABLED"
        );
    }

    #[test]
    fn physical_purge_removes_only_the_requested_row() {
        let mut rows = vec![(1_u64, "a"), (2, "b"), (3, "c")];
        assert!(purge_by_id(&mut rows, 2));
        assert_eq!(rows, vec![(1, "a"), (3, "c")]);
        assert!(!purge_by_id(&mut rows, 9));
    }

    #[test]
    fn physical_purge_is_restricted_to_admin() {
        use orion_contracts::{
            CancellationToken, CorrelationId, ReadConsistency, TenantScope, Uuid,
        };

        let context = |role| {
            CallContext::new(
                TenantScope::Global,
                CorrelationId::new(Uuid::from_bytes([1; 16])),
                CancellationToken::new(),
                ReadConsistency::Primary,
                role,
            )
        };
        let mut rows = vec![(1_u64, "a"), (2, "b")];
        let denied = purge_by_id_admin(&context(ProjectionRole::Operator), &mut rows, 1)
            .expect_err("operator cannot physically purge");
        assert_eq!(denied.kind(), ErrorKind::Forbidden);
        assert_eq!(denied.code(), "ORION_DATA_PURGE_FORBIDDEN");
        assert_eq!(rows.len(), 2, "denied purge leaves rows intact");
        let audit = purge_by_id_admin(&context(ProjectionRole::Admin), &mut rows, 1)
            .expect("admin purge");
        assert_eq!(audit, PURGE_AUDIT_ADMIN);
        assert_eq!(rows, vec![(2, "b")]);
        assert_eq!(
            purge_by_id_admin(&context(ProjectionRole::Admin), &mut rows, 9)
                .expect_err("missing row")
                .kind(),
            ErrorKind::NotFound
        );
    }

    #[test]
    fn page_resolves_a_signed_keyset_cursor() {
        let key = b"pagination-key";
        let mut payload = vec![2_u8];
        payload.extend_from_slice(&100_u64.to_le_bytes());
        payload.extend_from_slice(&7_u64.to_le_bytes());
        let token = sign_cursor(key, &payload);
        let spec = resolve_page(&CursorRequest::new(9_999, Some(token)), key).expect("v2 cursor");
        assert_eq!(
            spec.keyset_after,
            Some(orion_contracts::KeysetCursor::new(100, 7))
        );
        assert_eq!(spec.effective_offset(), 0, "keyset ignores offset");
        // v1 offset payloads keep working unchanged.
        let v1 = sign_cursor(key, &42_u64.to_le_bytes());
        let legacy = resolve_page(&CursorRequest::new(9, Some(v1)), key).expect("v1 cursor");
        assert_eq!(legacy.effective_offset(), 42);
        assert_eq!(legacy.keyset_after, None);
    }
}
