//! Exact-sum monetary allocation across weighted recipients (`no_std`).

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::decimal::{Decimal, decimal_overflow_err};
use crate::decimal_wide::{Sign, U256, signed_from_u256};
use crate::error::{DomainError, ErrorKind};

const fn invalid_allocation(message: &'static str) -> DomainError {
    DomainError::new(ErrorKind::InvalidInput, "DECIMAL_ALLOCATION_INVALID", message)
}

/// Distributes `total` across `weights` at `target_scale`, writing one share per
/// weight into `out` so that the exact sum of all shares equals `total` (at
/// `target_scale` when `total` is representable at `target_scale`).
///
/// Uses the largest-remainder method so leftover smallest units go to the shares
/// with the largest fractional remainders (ties broken by earliest index).
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidInput`] if `weights` is empty, `out.len() != weights.len()`,
/// any weight is `0` when all weights sum to `0`, `target_scale > Decimal::MAX_SCALE`,
/// or `total` cannot be represented cleanly at `target_scale`.
pub(crate) fn allocate_into(
    total: Decimal,
    weights: &[u64],
    target_scale: u8,
    out: &mut [Decimal],
) -> Result<(), DomainError> {
    if weights.is_empty() || out.len() != weights.len() {
        return Err(invalid_allocation("weights and output slice must be non-empty and equal length"));
    }
    if target_scale > Decimal::MAX_SCALE {
        return Err(decimal_overflow_err());
    }
    let total_weight: u128 = weights.iter().try_fold(0_u128, |acc, &w| acc.checked_add(u128::from(w)))
        .ok_or_else(decimal_overflow_err)?;
    if total_weight == 0 {
        return Err(invalid_allocation("sum of allocation weights must be positive"));
    }

    let aligned = align_exact_for_allocation(total, target_scale)?;
    let sign = Sign::from_i128(aligned.mantissa());
    let total_units = aligned.mantissa().unsigned_abs();
    let total_w = U256::from_u128(total_weight);

    let mut assigned = 0_u128;
    for (index, &weight) in weights.iter().enumerate() {
        let num = U256::mul_u128(total_units, u128::from(weight));
        let (quot, _rem) = num.div_rem(total_w).ok_or_else(decimal_overflow_err)?;
        let base_units = quot.to_u128().ok_or_else(decimal_overflow_err)?;
        assigned = assigned.checked_add(base_units).ok_or_else(decimal_overflow_err)?;
        let signed = signed_from_u256(U256::from_u128(base_units), sign)?;
        out[index] = Decimal::new(signed, target_scale)?;
    }

    let leftover = total_units.saturating_sub(assigned);
    let step: i128 = match sign {
        Sign::Positive => 1,
        Sign::Negative => -1,
    };

    // Distribute `leftover` smallest units (always < weights.len()) to the largest remainders.
    // Because `leftover < weights.len()`, we can pick the top remainder iteratively without alloc.
    let mut granted = 0_u128;
    let mut last_picked_rem: Option<(U256, usize)> = None;
    while granted < leftover {
        let mut best_idx: Option<usize> = None;
        let mut best_rem = U256::ZERO;
        for (index, &weight) in weights.iter().enumerate() {
            let num = U256::mul_u128(total_units, u128::from(weight));
            let (_quot, rem) = num.div_rem(total_w).ok_or_else(decimal_overflow_err)?;
            if let Some((prev_rem, prev_idx)) = last_picked_rem {
                let cmp = rem.cmp_val(prev_rem);
                if matches!(cmp, core::cmp::Ordering::Greater)
                    || (matches!(cmp, core::cmp::Ordering::Equal) && index <= prev_idx)
                {
                    continue;
                }
            }
            let better = match best_idx {
                None => true,
                Some(_) => matches!(rem.cmp_val(best_rem), core::cmp::Ordering::Greater),
            };
            if better {
                best_rem = rem;
                best_idx = Some(index);
            }
        }
        let chosen = best_idx.ok_or_else(decimal_overflow_err)?;
        let bumped = out[chosen]
            .mantissa()
            .checked_add(step)
            .ok_or_else(decimal_overflow_err)?;
        out[chosen] = Decimal::new(bumped, target_scale)?;
        last_picked_rem = Some((best_rem, chosen));
        granted += 1;
    }

    Ok(())
}

/// Allocates `total` across `weights` at `target_scale`, returning a `Vec<Decimal>`
/// whose exact sum equals `total`.
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidInput`] on invalid weights, scale, or overflow.
#[cfg(feature = "alloc")]
pub(crate) fn allocate(total: Decimal, weights: &[u64], target_scale: u8) -> Result<Vec<Decimal>, DomainError> {
    let mut out = alloc::vec![Decimal::ZERO; weights.len()];
    allocate_into(total, weights, target_scale, &mut out)?;
    Ok(out)
}

fn align_exact_for_allocation(total: Decimal, target_scale: u8) -> Result<Decimal, DomainError> {
    if total.scale() == target_scale {
        return Ok(total);
    }
    if total.scale() < target_scale {
        return total.checked_rescale(target_scale);
    }
    let normalized = total.normalize();
    if normalized.scale() <= target_scale {
        normalized.checked_rescale(target_scale)
    } else {
        Err(invalid_allocation("total has finer precision than target allocation scale"))
    }
}
