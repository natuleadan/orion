//! Safe `UnitOfWork` implementation with atomic outbox staging and sanitized `ErrorTranslator`.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::fmt;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::lock::{Lock, LockFactory};

use orion_contracts::{BoxFuture, DomainError, ErrorKind, ErrorTranslator, UnitOfWork};

use crate::outbox::OutboxRecord;

/// In-memory [`UnitOfWork`] supporting atomic outbox staging and best-effort `Drop` rollback.
///
/// The lock primitive is injected through `F`; hosts keep using [`InMemoryUnitOfWork`].
#[expect(clippy::type_complexity, reason = "staged entries pair one shared lock per record batch")]
pub struct GenericInMemoryUnitOfWork<F: LockFactory> {
    committed: Arc<AtomicBool>,
    rolled_back: Arc<AtomicBool>,
    tx_tag: &'static str,
    staged_outbox: Vec<(Arc<F::Lock<Vec<OutboxRecord>>>, OutboxRecord)>,
}

impl<F: LockFactory> fmt::Debug for GenericInMemoryUnitOfWork<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GenericInMemoryUnitOfWork")
            .field("tx_tag", &self.tx_tag)
            .finish_non_exhaustive()
    }
}

/// Host alias keeping the [`std`] mutex behind the generic unit of work.
#[cfg(feature = "std")]
pub type InMemoryUnitOfWork = GenericInMemoryUnitOfWork<crate::lock::StdFactory>;

impl<F: LockFactory> GenericInMemoryUnitOfWork<F> {
    /// Creates a new uncommitted in-memory unit of work.
    #[must_use]
    pub fn new() -> Self {
        Self {
            committed: Arc::new(AtomicBool::new(false)),
            rolled_back: Arc::new(AtomicBool::new(false)),
            tx_tag: "in-memory-tx",
            staged_outbox: Vec::new(),
        }
    }

    /// Creates a unit of work backed by external atomic flags for drop observation.
    #[must_use]
    pub const fn with_flags(
        committed: Arc<AtomicBool>,
        rolled_back: Arc<AtomicBool>,
    ) -> Self {
        Self {
            committed,
            rolled_back,
            tx_tag: "in-memory-tx",
            staged_outbox: Vec::new(),
        }
    }

    /// Stages an [`OutboxRecord`] to be flushed atomically upon `commit()`.
    pub fn stage_outbox(
        &mut self,
        target: Arc<F::Lock<Vec<OutboxRecord>>>,
        record: OutboxRecord,
    ) {
        self.staged_outbox.push((target, record));
    }

    /// Returns the engine-specific transaction tag.
    #[must_use]
    pub const fn tx_tag(&self) -> &'static str {
        self.tx_tag
    }
}

impl<F: LockFactory> Default for GenericInMemoryUnitOfWork<F> {
    fn default() -> Self {
        Self::new()
    }
}

impl<F: LockFactory + 'static> UnitOfWork for GenericInMemoryUnitOfWork<F>
where
    F::Lock<Vec<OutboxRecord>>: Send + Sync + 'static,
{
    fn commit(mut self: Box<Self>) -> BoxFuture<'static, Result<(), DomainError>> {
        Box::pin(async move {
            let mut targets: Vec<Arc<F::Lock<Vec<OutboxRecord>>>> = Vec::new();
            let mut buckets: Vec<Vec<OutboxRecord>> = Vec::new();
            for (target, record) in self.staged_outbox.drain(..) {
                let index = if let Some(index) =
                    targets.iter().position(|known| Arc::ptr_eq(known, &target))
                {
                    index
                } else {
                    targets.push(target);
                    buckets.push(Vec::new());
                    targets.len() - 1
                };
                buckets[index].push(record);
            }
            let mut guards = Vec::with_capacity(targets.len());
            for target in &targets {
                guards.push(target.lock().map_err(|_poison| {
                    DomainError::new(
                        ErrorKind::Internal,
                        "ORION_DATA_OUTBOX_LOCK",
                        "outbox lock poisoned",
                    )
                })?);
            }
            for (guard, records) in guards.iter_mut().zip(buckets) {
                guard.extend(records);
            }
            self.committed.store(true, Ordering::SeqCst);
            Ok(())
        })
    }

    fn rollback(mut self: Box<Self>) -> BoxFuture<'static, Result<(), DomainError>> {
        Box::pin(async move {
            self.staged_outbox.clear();
            self.rolled_back.store(true, Ordering::SeqCst);
            Ok(())
        })
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

impl<F: LockFactory> Drop for GenericInMemoryUnitOfWork<F> {
    fn drop(&mut self) {
        if !self.committed.load(Ordering::SeqCst) {
            self.staged_outbox.clear();
            self.rolled_back.store(true, Ordering::SeqCst);
        }
    }
}

/// Default [`ErrorTranslator`] mapping common external engine codes without leaking SQL/details.
#[derive(Debug, Clone, Copy, Default)]
pub struct StandardErrorTranslator;

impl StandardErrorTranslator {
    /// Formats a sanitized RFC 9457 `application/problem+json` body for `err`.
    #[must_use]
    pub fn to_problem_json(err: &DomainError) -> String {
        let status = err.kind().http_status();
        let code = escape_json_component(err.code());
        let detail = escape_json_component(err.message());
        format!(
            "{{\"type\":\"about:blank\",\"title\":\"{code}\",\"status\":{status},\"detail\":\"{detail}\"}}"
        )
    }
}

fn escape_json_component(value: &str) -> String {
    use core::fmt::Write as _;
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(escaped, "\\u{:04x}", u32::from(c));
            }
            c => escaped.push(c),
        }
    }
    escaped
}

impl ErrorTranslator for StandardErrorTranslator {
    fn translate_code(&self, external_code: &str) -> DomainError {
        match external_code {
            "23505" | "UNIQUE_VIOLATION" | "DUPLICATE_KEY" => DomainError::new(
                ErrorKind::Conflict,
                "ORION_DATA_CONFLICT",
                "resource already exists",
            ),
            "40P01" | "40001" | "DEADLOCK" | "SERIALIZATION_FAILURE" | "SQLITE_BUSY" | "SQLITE_LOCKED" => {
                DomainError::new(
                    ErrorKind::Unavailable,
                    "ORION_DATA_CONTENTION",
                    "transient storage contention",
                )
            }
            "57014" | "TIMEOUT" | "QUERY_TIMEOUT" | "SQLITE_INTERRUPT" => DomainError::new(
                ErrorKind::Timeout,
                "ORION_DATA_TIMEOUT",
                "storage operation timed out",
            ),
            "08000" | "08001" | "08003" | "08004" | "08006" | "08007"
            | "CONNECTION_FAILURE" | "CONNECTION_CLOSED" | "CONNECTION_REFUSED" => {
                DomainError::new(
                    ErrorKind::Unavailable,
                    "ORION_DATA_CONNECTION",
                    "storage connection unavailable",
                )
            }
            "NO_ROWS" | "NOT_FOUND" => DomainError::new(
                ErrorKind::NotFound,
                "ORION_DATA_NOT_FOUND",
                "requested record not found",
            ),
            "23503" | "FOREIGN_KEY_VIOLATION" => DomainError::new(
                ErrorKind::InvalidInput,
                "ORION_DATA_FOREIGN_KEY",
                "referenced record is invalid",
            ),
            "23502" | "23514" | "23000" | "CONSTRAINT_VIOLATION" => DomainError::new(
                ErrorKind::InvalidInput,
                "ORION_DATA_CONSTRAINT",
                "storage constraint violation",
            ),
            _ => DomainError::new(
                ErrorKind::Internal,
                "ORION_DATA_STORAGE_FAILURE",
                "storage operation failed",
            ),
        }
    }
}

/// Transaction scope binding a single consumable [`UnitOfWork`] to one case.
///
/// Cases receive `&CallContext` (immutable) plus `&mut TxScope` (or the boxed
/// unit of work directly); the context never owns the unit of work.
pub struct TxScope {
    uow: Option<Box<dyn UnitOfWork>>,
}

impl TxScope {
    /// Opens a scope around `uow`.
    #[must_use]
    pub fn new(uow: Box<dyn UnitOfWork>) -> Self {
        Self { uow: Some(uow) }
    }

    /// Runs `f` against the inner unit of work without exposing it.
    pub fn with_uow<R>(&self, f: impl FnOnce(&dyn UnitOfWork) -> R) -> Option<R> {
        self.uow.as_deref().map(f)
    }

    /// Returns `true` after `commit`/`rollback` consumed the unit of work.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.uow.is_none()
    }

    /// Commits the scope, consuming the unit of work exactly once.
    pub fn commit(&mut self) -> BoxFuture<'_, Result<(), DomainError>> {
        Box::pin(async move {
            let Some(uow) = self.uow.take() else {
                return Err(DomainError::new(
                    ErrorKind::Conflict,
                    "TX_SCOPE_CLOSED",
                    "transaction scope already closed",
                ));
            };
            uow.commit().await
        })
    }

    /// Rolls the scope back, consuming the unit of work exactly once.
    pub fn rollback(&mut self) -> BoxFuture<'_, Result<(), DomainError>> {
        Box::pin(async move {
            let Some(uow) = self.uow.take() else {
                return Err(DomainError::new(
                    ErrorKind::Conflict,
                    "TX_SCOPE_CLOSED",
                    "transaction scope already closed",
                ));
            };
            uow.rollback().await
        })
    }
}

impl core::fmt::Debug for TxScope {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TxScope(..)")
    }
}

#[cfg(test)]
mod translator_tests {
    use orion_contracts::{ErrorKind, ErrorTranslator};

    use super::StandardErrorTranslator;

    #[test]
    fn translates_extended_sql_codes_and_never_leaks_unknown_input() {
        let tr = StandardErrorTranslator;
        assert_eq!(tr.translate_code("40001").kind(), ErrorKind::Unavailable);
        assert_eq!(tr.translate_code("SQLITE_LOCKED").kind(), ErrorKind::Unavailable);
        assert_eq!(tr.translate_code("57014").kind(), ErrorKind::Timeout);
        assert_eq!(tr.translate_code("08006").kind(), ErrorKind::Unavailable);
        assert_eq!(tr.translate_code("23502").kind(), ErrorKind::InvalidInput);
        assert_eq!(tr.translate_code("23514").kind(), ErrorKind::InvalidInput);

        let raw = "SELECT * FROM users WHERE password='super_secret_canary'";
        let err = tr.translate_code(raw);
        assert_eq!(err.kind(), ErrorKind::Internal);
        assert!(!err.message().contains("super_secret_canary"));
        assert!(!err.code().contains("super_secret_canary"));
    }
}
