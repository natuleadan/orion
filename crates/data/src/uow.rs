//! Safe `UnitOfWork` implementation and sanitized `ErrorTranslator`.

use core::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use orion_contracts::{BoxFuture, DomainError, ErrorKind, ErrorTranslator, UnitOfWork};

/// In-memory [`UnitOfWork`] demonstrating safe `as_any_mut` downcast and best-effort `Drop`.
#[derive(Debug)]
pub struct InMemoryUnitOfWork {
    committed: Arc<AtomicBool>,
    rolled_back: Arc<AtomicBool>,
    tx_tag: &'static str,
}

impl InMemoryUnitOfWork {
    /// Creates a new uncommitted in-memory unit of work.
    #[must_use]
    pub fn new() -> Self {
        Self {
            committed: Arc::new(AtomicBool::new(false)),
            rolled_back: Arc::new(AtomicBool::new(false)),
            tx_tag: "in-memory-tx",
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
        }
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
    fn commit(self: Box<Self>) -> BoxFuture<'static, Result<(), DomainError>> {
        Box::pin(async move {
            self.committed.store(true, Ordering::SeqCst);
            Ok(())
        })
    }

    fn rollback(self: Box<Self>) -> BoxFuture<'static, Result<(), DomainError>> {
        Box::pin(async move {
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
            self.rolled_back.store(true, Ordering::SeqCst);
        }
    }
}

/// Default [`ErrorTranslator`] mapping common external engine codes without leaking SQL/details.
#[derive(Debug, Clone, Copy, Default)]
pub struct StandardErrorTranslator;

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
