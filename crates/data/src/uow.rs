//! Safe `UnitOfWork` implementation with atomic outbox staging and sanitized `ErrorTranslator`.

use core::any::Any;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use orion_contracts::{BoxFuture, DomainError, ErrorKind, ErrorTranslator, UnitOfWork};

use crate::outbox::OutboxRecord;

/// In-memory [`UnitOfWork`] supporting atomic outbox staging and best-effort `Drop` rollback.
#[derive(Debug)]
pub struct InMemoryUnitOfWork {
    committed: Arc<AtomicBool>,
    rolled_back: Arc<AtomicBool>,
    tx_tag: &'static str,
    staged_outbox: Vec<(Arc<Mutex<Vec<OutboxRecord>>>, OutboxRecord)>,
}

impl InMemoryUnitOfWork {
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
    pub fn stage_outbox(&mut self, target: Arc<Mutex<Vec<OutboxRecord>>>, record: OutboxRecord) {
        self.staged_outbox.push((target, record));
    }

    /// Returns the engine-specific transaction tag.
    #[must_use]
    pub const fn tx_tag(&self) -> &'static str {
        self.tx_tag
    }
}

impl Default for InMemoryUnitOfWork {
    fn default() -> Self {
        Self::new()
    }
}

impl UnitOfWork for InMemoryUnitOfWork {
    fn commit(mut self: Box<Self>) -> BoxFuture<'static, Result<(), DomainError>> {
        Box::pin(async move {
            let mut targets: Vec<Arc<Mutex<Vec<OutboxRecord>>>> = Vec::new();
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

impl Drop for InMemoryUnitOfWork {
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
        let code = err.code().replace('"', "\\\"");
        let detail = err.message().replace('"', "\\\"");
        format!(
            "{{\"type\":\"about:blank\",\"title\":\"{code}\",\"status\":{status},\"detail\":\"{detail}\"}}"
        )
    }
}

impl ErrorTranslator for StandardErrorTranslator {
    fn translate_code(&self, external_code: &str) -> DomainError {
        match external_code {
            "23505" | "UNIQUE_VIOLATION" | "DUPLICATE_KEY" => DomainError::new(
                ErrorKind::Conflict,
                "ORION_DATA_CONFLICT",
                "resource already exists",
            ),
            "40P01" | "DEADLOCK" | "SQLITE_BUSY" => DomainError::new(
                ErrorKind::Unavailable,
                "ORION_DATA_CONTENTION",
                "transient storage contention",
            ),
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
            _ => DomainError::new(
                ErrorKind::Internal,
                "ORION_DATA_STORAGE_FAILURE",
                "storage operation failed",
            ),
        }
    }
}
