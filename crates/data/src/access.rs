//! Bounded pagination, full CRUD guards and physical row removal helpers.

use alloc::vec::Vec;

use orion_contracts::{DomainError, ErrorKind};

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
/// A missing cursor yields offset zero without verification; a present cursor
/// must carry exactly eight little-endian offset bytes.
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
    let offset = match request.cursor.as_deref() {
        None => 0_u64,
        Some(token) => {
            let payload = verify_cursor(key, token)?;
            let bytes: [u8; 8] = payload
                .as_slice()
                .try_into()
                .map_err(|_err| invalid_cursor())?;
            u64::from_le_bytes(bytes)
        }
    };
    Ok(QuerySpec::new(request.effective_limit(), offset))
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
}
