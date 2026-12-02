//! Atomic in-memory inventory and monetary ledger enforcing strict conservation invariants.

use alloc::borrow::ToOwned;
use alloc::collections::BTreeMap;
use alloc::string::String;
use core::fmt;

use crate::lock::{Lock, LockFactory};

use orion_contracts::{DomainError, ErrorKind};

/// Thread-safe in-memory ledger for atomic stock reservation and self-transfer-safe transfers.
///
/// The lock primitive is injected through `F`; hosts keep using [`InMemoryLedger`].
pub struct GenericInMemoryLedger<F: LockFactory> {
    stock: F::Lock<BTreeMap<String, u64>>,
    balances: F::Lock<BTreeMap<String, u64>>,
}

impl<F: LockFactory> fmt::Debug for GenericInMemoryLedger<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GenericInMemoryLedger")
            .finish_non_exhaustive()
    }
}

/// Host alias keeping the [`std`] mutex behind the generic ledger.
#[cfg(feature = "std")]
pub type InMemoryLedger = GenericInMemoryLedger<crate::lock::StdFactory>;

impl<F: LockFactory> Default for GenericInMemoryLedger<F> {
    fn default() -> Self {
        Self {
            stock: F::Lock::new(BTreeMap::new()),
            balances: F::Lock::new(BTreeMap::new()),
        }
    }
}

impl<F: LockFactory> GenericInMemoryLedger<F> {
    /// Creates an empty [`InMemoryLedger`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Seeds `units` of `sku` into inventory.
    ///
    /// # Errors
    /// Returns [`DomainError`] on lock poisoning.
    pub fn seed_stock(&self, sku: &str, units: u64) -> Result<(), DomainError> {
        let mut guard = self.stock.lock().map_err(|_p| lock_err())?;
        guard.insert(sku.to_owned(), units);
        Ok(())
    }

    /// Atomically reserves `qty` units of `sku`, failing with [`ErrorKind::Conflict`] (`409`)
    /// when remaining stock is insufficient (preventing oversell).
    ///
    /// # Errors
    /// Returns [`DomainError`] (`InvalidInput`, `NotFound`, or `Conflict`).
    pub fn purchase_stock(&self, sku: &str, qty: u64) -> Result<u64, DomainError> {
        if qty == 0 {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "ORION_DATA_ZERO_QTY",
                "purchase quantity must be positive",
            ));
        }
        let mut guard = self.stock.lock().map_err(|_p| lock_err())?;
        let Some(avail) = guard.get_mut(sku) else {
            return Err(DomainError::new(
                ErrorKind::NotFound,
                "ORION_DATA_SKU_NOT_FOUND",
                "inventory item not found",
            ));
        };
        if *avail < qty {
            return Err(DomainError::new(
                ErrorKind::Conflict,
                "ORION_DATA_OUT_OF_STOCK",
                "insufficient inventory",
            ));
        }
        *avail -= qty;
        Ok(*avail)
    }

    /// Returns current stock for `sku`.
    ///
    /// # Errors
    /// Returns [`DomainError`] on lock poisoning.
    pub fn stock_of(&self, sku: &str) -> Result<u64, DomainError> {
        let guard = self.stock.lock().map_err(|_p| lock_err())?;
        Ok(guard.get(sku).copied().unwrap_or(0))
    }

    /// Sets `account` balance.
    ///
    /// # Errors
    /// Returns [`DomainError`] on lock poisoning.
    pub fn seed_balance(&self, account: &str, amount: u64) -> Result<(), DomainError> {
        let mut guard = self.balances.lock().map_err(|_p| lock_err())?;
        guard.insert(account.to_owned(), amount);
        Ok(())
    }

    /// Atomically transfers `amount` from `from` to `to`, handling `from == to` self-transfers
    /// without double-debit or balance inflation.
    ///
    /// # Errors
    /// Returns [`DomainError`] (`NotFound`, `Conflict`, or `InvalidInput`).
    pub fn transfer_balance(
        &self,
        from: &str,
        to: &str,
        amount: u64,
    ) -> Result<(), DomainError> {
        if amount == 0 {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "ORION_DATA_ZERO_AMOUNT",
                "transfer amount must be positive",
            ));
        }
        let mut guard = self.balances.lock().map_err(|_p| lock_err())?;
        let Some(&src_bal) = guard.get(from) else {
            return Err(DomainError::new(
                ErrorKind::NotFound,
                "ORION_DATA_ACCOUNT_NOT_FOUND",
                "source account not found",
            ));
        };
        if !guard.contains_key(to) {
            return Err(DomainError::new(
                ErrorKind::NotFound,
                "ORION_DATA_ACCOUNT_NOT_FOUND",
                "destination account not found",
            ));
        }
        if src_bal < amount {
            return Err(DomainError::new(
                ErrorKind::Conflict,
                "ORION_DATA_INSUFFICIENT_FUNDS",
                "insufficient funds",
            ));
        }
        if from == to {
            return Ok(());
        }
        let Some(new_dst) = guard.get(to).and_then(|v| v.checked_add(amount)) else {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "ORION_DATA_BALANCE_OVERFLOW",
                "destination balance overflow",
            ));
        };
        guard.insert(from.to_owned(), src_bal - amount);
        guard.insert(to.to_owned(), new_dst);
        Ok(())
    }

    /// Returns sum of all account balances for conservation checks.
    ///
    /// # Errors
    /// Returns [`DomainError`] on lock poisoning.
    pub fn total_balance(&self) -> Result<u128, DomainError> {
        let guard = self.balances.lock().map_err(|_p| lock_err())?;
        Ok(guard.values().map(|v| u128::from(*v)).sum())
    }
}

fn lock_err() -> DomainError {
    DomainError::new(
        ErrorKind::Internal,
        "ORION_DATA_LEDGER_LOCK",
        "ledger lock poisoned",
    )
}
