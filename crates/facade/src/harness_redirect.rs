//! Bounded `Location` following for the in-memory `TestHarness`.

use std::collections::BTreeSet;

use orion_contracts::{DomainError, ErrorKind};
use orion_security::HeaderSanitize;

use crate::harness::HarnessResponse;

pub(crate) const MAX_HARNESS_REDIRECTS: usize = 3;

/// Follows a bounded chain of `Location` headers using `handler`.
///
/// # Errors
///
/// Returns [`DomainError`] on unsafe `Location`, redirect loop or hop limit.
pub(crate) fn follow_redirects<F>(
    method: &str,
    path: &str,
    body: &[u8],
    max_redirects: usize,
    mut handler: F,
) -> Result<HarnessResponse, DomainError>
where
    F: FnMut(&str, &str, &[u8]) -> HarnessResponse,
{
    let mut current = String::from(path);
    let mut visited = BTreeSet::new();
    visited.insert(current.clone());
    for _ in 0..=max_redirects {
        let response = handler(method, &current, body);
        if !(300..400).contains(&response.status) {
            return Ok(response);
        }
        let Some(location) = response.headers.get("location") else {
            return Ok(response);
        };
        let safe = HeaderSanitize::sanitize_component(location);
        if safe.is_empty() || safe.contains('\0') || safe.contains('\r') || safe.contains('\n') {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "HARNESS_REDIRECT_UNSAFE",
                "unsafe redirect location",
            ));
        }
        if !visited.insert(safe.clone()) {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "HARNESS_REDIRECT_LOOP",
                "redirect loop detected",
            ));
        }
        current = safe;
    }
    Err(DomainError::new(
        ErrorKind::InvalidInput,
        "HARNESS_REDIRECT_LIMIT",
        "too many redirects",
    ))
}
