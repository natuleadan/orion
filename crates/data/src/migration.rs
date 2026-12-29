//! Forward-only migration checksum verification (`#![no_std]` + `alloc`, `feature = "crypto"`).
//!
//! Computes SHA-256 digests over migration script bodies and verifies applied
//! history in constant time without executing or parsing SQL text.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use orion_contracts::{DomainError, ErrorKind};

/// Candidate migration script supplied by the application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationScript {
    /// Strictly increasing non-zero migration version number.
    pub version: u64,
    /// Human-readable migration name.
    pub name: String,
    /// Canonical migration script body hashed for tamper detection.
    pub body: String,
}

/// Historical migration already recorded in the target store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedMigration {
    /// Version number recorded when applied.
    pub version: u64,
    /// Lowercase hex-encoded SHA-256 digest of the applied body.
    pub checksum_hex: String,
}

/// Computes the lowercase hex SHA-256 digest of `body`.
#[must_use]
pub fn migration_checksum_hex(body: &str) -> String {
    let digest = orion_crypto::sha256(body.as_bytes());
    orion_crypto::encode_hex(&digest)
}

/// Validates script ordering, verifies every [`AppliedMigration`] checksum in
/// constant time, and returns the unapplied pending scripts in ascending order.
///
/// # Errors
///
/// - [`ErrorKind::InvalidInput`] (`ORION_DATA_MIGRATION_ORDER`) if any script has
///   `version == 0` or versions are not strictly ascending.
/// - [`ErrorKind::Conflict`] (`ORION_DATA_MIGRATION_MISMATCH`) if an applied
///   version is missing from `scripts` or its SHA-256 digest does not match.
pub fn plan_pending_migrations<'a>(
    scripts: &'a [MigrationScript],
    applied: &[AppliedMigration],
) -> Result<Vec<&'a MigrationScript>, DomainError> {
    let mut prev_version = 0_u64;
    for script in scripts {
        if script.version == 0 || script.version <= prev_version {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "ORION_DATA_MIGRATION_ORDER",
                "migration versions must be non-zero and strictly ascending",
            ));
        }
        prev_version = script.version;
    }

    let mut seen_applied = BTreeSet::new();
    let mut max_applied = 0_u64;
    for record in applied {
        if !seen_applied.insert(record.version) {
            return Err(DomainError::new(
                ErrorKind::Conflict,
                "ORION_DATA_MIGRATION_MISMATCH",
                "duplicate applied migration version recorded",
            ));
        }
        let Ok(idx) = scripts.binary_search_by_key(&record.version, |s| s.version) else {
            return Err(DomainError::new(
                ErrorKind::Conflict,
                "ORION_DATA_MIGRATION_MISMATCH",
                "applied migration version is missing from script catalog",
            ));
        };
        let script = &scripts[idx];
        let expected = migration_checksum_hex(&script.body);
        let actual_lower = record.checksum_hex.to_ascii_lowercase();
        if !orion_crypto::ct_eq(expected.as_bytes(), actual_lower.as_bytes()) {
            return Err(DomainError::new(
                ErrorKind::Conflict,
                "ORION_DATA_MIGRATION_MISMATCH",
                "applied migration checksum does not match script body",
            ));
        }
        if record.version > max_applied {
            max_applied = record.version;
        }
    }

    let mut pending = Vec::new();
    for script in scripts {
        if seen_applied.contains(&script.version) {
            continue;
        }
        if script.version < max_applied {
            return Err(DomainError::new(
                ErrorKind::Conflict,
                "ORION_DATA_MIGRATION_ORDER",
                "unapplied migration precedes an already-applied version",
            ));
        }
        pending.push(script);
    }
    Ok(pending)
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::vec;

    use orion_contracts::ErrorKind;

    use super::{
        AppliedMigration, MigrationScript, migration_checksum_hex, plan_pending_migrations,
    };

    #[test]
    fn verifies_checksums_rejects_tampering_and_returns_pending_tail() {
        let s1 = MigrationScript {
            version: 1,
            name: String::from("init"),
            body: String::from("CREATE TABLE t (id INT);"),
        };
        let s2 = MigrationScript {
            version: 2,
            name: String::from("idx"),
            body: String::from("CREATE INDEX i ON t(id);"),
        };
        let applied_ok = vec![AppliedMigration {
            version: 1,
            checksum_hex: migration_checksum_hex(&s1.body),
        }];
        let scripts = [s1.clone(), s2.clone()];
        let pending = plan_pending_migrations(&scripts, &applied_ok).expect("plan");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].version, 2);

        // Tampered body -> Conflict.
        let mut tampered_s1 = s1.clone();
        tampered_s1.body.push_str(" -- modified");
        assert_eq!(
            plan_pending_migrations(&[tampered_s1, s2.clone()], &applied_ok)
                .expect_err("tampered")
                .kind(),
            ErrorKind::Conflict
        );

        // Missing historical migration -> Conflict.
        assert_eq!(
            plan_pending_migrations(core::slice::from_ref(&s2), &applied_ok)
                .expect_err("missing history")
                .kind(),
            ErrorKind::Conflict
        );

        // Backfilled gap (v1 unapplied while v2 is already applied) -> Conflict.
        let applied_v2 = vec![AppliedMigration {
            version: 2,
            checksum_hex: migration_checksum_hex(&s2.body),
        }];
        assert_eq!(
            plan_pending_migrations(&scripts, &applied_v2)
                .expect_err("backfilled gap rejected")
                .kind(),
            ErrorKind::Conflict
        );

        // Duplicate applied version -> Conflict.
        let dup_applied = vec![applied_ok[0].clone(), applied_ok[0].clone()];
        assert_eq!(
            plan_pending_migrations(&scripts, &dup_applied)
                .expect_err("duplicate applied rejected")
                .kind(),
            ErrorKind::Conflict
        );

        // Unsorted / zero version -> InvalidInput.
        assert_eq!(
            plan_pending_migrations(&[s2, s1], &[])
                .expect_err("unsorted")
                .kind(),
            ErrorKind::InvalidInput
        );
    }
}
