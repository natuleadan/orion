//! Exact `u128` rational pacing limiter with cancellable reservations and live reconfiguration (`no_std`).

/// Exact fractional refill cadence (`tokens` replenished every `period_ns` ns).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RationalRate {
    tokens: u64,
    period_ns: u64,
}

impl RationalRate {
    /// Creates a canonicalized rational rate (`tokens > 0`, `period_ns > 0`).
    #[must_use]
    pub const fn new(tokens: u64, period_ns: u64) -> Option<Self> {
        if tokens == 0 || period_ns == 0 {
            return None;
        }
        let g = gcd_u64(tokens, period_ns);
        Some(Self {
            tokens: tokens / g,
            period_ns: period_ns / g,
        })
    }

    /// Numerator of the simplified token-per-period fraction.
    #[must_use]
    pub const fn tokens(self) -> u64 {
        self.tokens
    }

    /// Computes the reduced denominator (period length in nanoseconds).
    #[must_use]
    pub const fn period_ns(self) -> u64 {
        self.period_ns
    }

    /// Exact nanoseconds needed to earn `weight` tokens, rounded up.
    #[must_use]
    pub fn cost_ns_ceil(self, weight: u64) -> Option<u128> {
        let num = u128::from(weight).checked_mul(u128::from(self.period_ns))?;
        let den = u128::from(self.tokens);
        Some(num.div_ceil(den))
    }

    /// Exact nanoseconds needed to earn `weight` tokens as `(whole_ns, rem_num)`.
    fn cost_exact(self, weight: u64) -> Option<(u128, u128)> {
        let num = u128::from(weight).checked_mul(u128::from(self.period_ns))?;
        let den = u128::from(self.tokens);
        Some((num / den, num % den))
    }
}

/// Ticket granted by [`PacingBucket::schedule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacingTicket {
    epoch: u64,
    units: u64,
    granted_at_ns: u64,
    eligible_at_ns: u64,
    delay_ns: u64,
    prev_tat_ns: u128,
    new_tat_ns: u128,
}

impl PacingTicket {
    /// Rate epoch active when this ticket was issued.
    #[must_use]
    pub const fn epoch(self) -> u64 {
        self.epoch
    }

    /// Delay in nanoseconds before execution (`0` if immediately eligible).
    #[must_use]
    pub const fn delay_ns(self) -> u64 {
        self.delay_ns
    }

    /// Timestamp in nanoseconds when the scheduled units become usable.
    #[must_use]
    pub const fn eligible_at_ns(self) -> u64 {
        self.eligible_at_ns
    }

    /// Units reserved by this ticket.
    #[must_use]
    pub const fn units(self) -> u64 {
        self.units
    }
}

/// Admission result produced by [`PacingBucket`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PacingOutcome {
    /// Request admitted; caller waits `ticket.delay_ns()` nanoseconds.
    Granted(PacingTicket),
    /// Waiting would exceed `max_delay_ns`; retry after `wait_until_eligible_ns`.
    Throttled {
        /// Nanoseconds until a request of the same weight fits within `max_delay_ns`.
        wait_until_eligible_ns: u64,
    },
    /// Requested units exceed the configured burst limit.
    OverBurst,
}

/// Single-key exact rational GCRA pacing bucket with live cadence/burst reconfiguration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacingBucket {
    cadence: RationalRate,
    burst_limit: u64,
    /// Theoretical arrival time in nanoseconds (exact `u128` timeline).
    tat_ns: u128,
    /// Fractional remainder numerator in `0..cadence.tokens`.
    tat_rem: u128,
    /// Whether any event has initialized `tat_ns`.
    initialized: bool,
    /// Monotonic epoch bumped when `cadence` changes after first use.
    epoch: u64,
}

impl PacingBucket {
    /// Creates a new pacing bucket with `cadence` and `burst_limit >= 1`.
    #[must_use]
    pub const fn new(cadence: RationalRate, burst_limit: u64) -> Option<Self> {
        if burst_limit == 0 {
            return None;
        }
        Some(Self {
            cadence,
            burst_limit,
            tat_ns: 0,
            tat_rem: 0,
            initialized: false,
            epoch: 0,
        })
    }

    /// Current replenishment cadence.
    #[must_use]
    pub const fn cadence(&self) -> RationalRate {
        self.cadence
    }

    /// Current burst ceiling.
    #[must_use]
    pub const fn burst_limit(&self) -> u64 {
        self.burst_limit
    }

    /// Current cadence epoch counter.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Attempts immediate admission (`max_delay_ns = 0`) for `units` at `now_ns`.
    #[must_use]
    pub fn try_take(&mut self, now_ns: u64, units: u64) -> PacingOutcome {
        self.schedule(now_ns, units, 0)
    }

    /// Attempts to schedule `units` at `now_ns` within a wait ceiling of `max_delay_ns`.
    #[must_use]
    pub fn schedule(&mut self, now_ns: u64, units: u64, max_delay_ns: u64) -> PacingOutcome {
        if units == 0 {
            return PacingOutcome::Granted(PacingTicket {
                epoch: self.epoch,
                units: 0,
                granted_at_ns: now_ns,
                eligible_at_ns: now_ns,
                delay_ns: 0,
                prev_tat_ns: self.tat_ns,
                new_tat_ns: self.tat_ns,
            });
        }
        if units > self.burst_limit {
            return PacingOutcome::OverBurst;
        }
        let now = u128::from(now_ns);
        let Some((cost_ns, cost_rem)) = self.cadence.cost_exact(units) else {
            return PacingOutcome::OverBurst;
        };
        let Some(burst_window_ns) = self.cadence.cost_ns_ceil(self.burst_limit) else {
            return PacingOutcome::OverBurst;
        };

        let (base_tat, base_rem) = if !self.initialized || self.tat_ns < now {
            (now, 0_u128)
        } else {
            (self.tat_ns, self.tat_rem)
        };

        let den = u128::from(self.cadence.tokens);
        let sum_rem = base_rem + cost_rem;
        let carry = sum_rem / den;
        let new_rem = sum_rem % den;
        let Some(new_tat) = base_tat.checked_add(cost_ns).and_then(|v| v.checked_add(carry)) else {
            return PacingOutcome::Throttled {
                wait_until_eligible_ns: u64::MAX,
            };
        };

        // Allow at `allow_at = new_tat - burst_window_ns` (rounded up if `new_rem > 0`).
        let effective_tat = if new_rem > 0 {
            new_tat.saturating_add(1)
        } else {
            new_tat
        };
        let allow_at = effective_tat.saturating_sub(burst_window_ns);
        let wait = allow_at.saturating_sub(now);
        let wait_u64 = u64::try_from(wait).unwrap_or(u64::MAX);

        if wait_u64 > max_delay_ns {
            let excess = wait_u64.saturating_sub(max_delay_ns);
            return PacingOutcome::Throttled {
                wait_until_eligible_ns: excess,
            };
        }

        let prev_tat = self.tat_ns;
        self.tat_ns = new_tat;
        self.tat_rem = new_rem;
        self.initialized = true;

        PacingOutcome::Granted(PacingTicket {
            epoch: self.epoch,
            units,
            granted_at_ns: now_ns,
            eligible_at_ns: now_ns.saturating_add(wait_u64),
            delay_ns: wait_u64,
            prev_tat_ns: prev_tat,
            new_tat_ns: new_tat,
        })
    }

    /// Refunds `ticket` at `now_ns` without over-crediting.
    ///
    /// Returns `false` if the cadence changed since issuance or if `units == 0`.
    pub fn refund(&mut self, now_ns: u64, ticket: PacingTicket) -> bool {
        if !self.initialized || ticket.units == 0 || ticket.epoch != self.epoch {
            return false;
        }
        if self.epoch == u64::MAX {
            return false;
        }
        let now = u128::from(now_ns);
        let Some((cost_ns, cost_rem)) = self.cadence.cost_exact(ticket.units) else {
            return false;
        };
        let den = u128::from(self.cadence.tokens);

        // Compute how much later work was stacked after this ticket.
        let later_debt = self.tat_ns.saturating_sub(ticket.new_tat_ns);
        let total_cost_num = cost_ns.saturating_mul(den).saturating_add(cost_rem);
        let current_num = self.tat_ns.saturating_mul(den).saturating_add(self.tat_rem);
        let floor_num = now
            .max(ticket.prev_tat_ns)
            .saturating_add(later_debt)
            .saturating_mul(den);

        let refunded_num = current_num.saturating_sub(total_cost_num).max(floor_num);
        self.tat_ns = refunded_num / den;
        self.tat_rem = refunded_num % den;
        true
    }

    /// Updates replenishment cadence in place at `now_ns`, preserving accumulated debt
    /// and advancing `epoch` (saturating at `u64::MAX`) when already initialized.
    pub fn reconfigure_cadence(&mut self, now_ns: u64, new_cadence: RationalRate) {
        if self.cadence == new_cadence {
            return;
        }
        let now = u128::from(now_ns);
        if self.initialized {
            if self.tat_ns < now {
                self.tat_ns = now;
                self.tat_rem = 0;
            } else {
                // Rescale fractional remainder into the new denominator.
                let old_den = u128::from(self.cadence.tokens);
                let new_den = u128::from(new_cadence.tokens);
                self.tat_rem = self.tat_rem.saturating_mul(new_den) / old_den;
            }
            self.epoch = self.epoch.saturating_add(1);
        }
        self.cadence = new_cadence;
    }

    /// Adjusts burst allowance at `now_ns` while keeping previously issued tickets valid.
    ///
    /// Returns `false` when `new_burst == 0`.
    pub fn reconfigure_burst(&mut self, now_ns: u64, new_burst: u64) -> bool {
        if new_burst == 0 {
            return false;
        }
        let now = u128::from(now_ns);
        if self.initialized && self.tat_ns < now {
            self.tat_ns = now;
            self.tat_rem = 0;
        }
        self.burst_limit = new_burst;
        true
    }
}

const fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

#[cfg(test)]
mod tests {
    use super::{PacingBucket, PacingOutcome, RationalRate};

    #[test]
    fn rational_rate_enforces_exact_pacing_and_conserves_tokens_on_refund() {
        // 3 tokens per 100_000_000 ns (100 ms), burst 3.
        let rate = RationalRate::new(3, 100_000_000).expect("valid rate");
        let mut bucket = PacingBucket::new(rate, 3).expect("valid bucket");

        // Consume full burst immediately.
        let PacingOutcome::Granted(t1) = bucket.schedule(0, 3, 0) else {
            panic!("burst of 3 should be immediately granted");
        };
        assert_eq!(t1.delay_ns(), 0);

        // Next token must wait ceil(100_000_000 / 3) = 33_333_334 ns.
        let PacingOutcome::Throttled { wait_until_eligible_ns } = bucket.schedule(0, 1, 0) else {
            panic!("4th token at t=0 must be throttled with max_delay=0");
        };
        assert_eq!(wait_until_eligible_ns, 33_333_334);

        // Schedule 1 token with sufficient max_delay, then refund it.
        let PacingOutcome::Granted(t2) = bucket.schedule(0, 1, 40_000_000) else {
            panic!("schedule within max_delay should succeed");
        };
        assert_eq!(t2.delay_ns(), 33_333_334);
        assert!(bucket.refund(0, t2), "refund must succeed");

        // After refunding t2, another 1-token schedule gets the exact same delay.
        let PacingOutcome::Granted(t3) = bucket.schedule(0, 1, 40_000_000) else {
            panic!("re-schedule after refund should succeed");
        };
        assert_eq!(t3.delay_ns(), 33_333_334);
    }

    #[test]
    fn cadence_change_bumps_epoch_while_burst_change_preserves_it() {
        let r_slow = RationalRate::new(1, 100_000_000).expect("rate");
        let r_fast = RationalRate::new(10, 100_000_000).expect("rate");
        let mut bucket = PacingBucket::new(r_slow, 2).expect("bucket");

        let PacingOutcome::Granted(ticket) = bucket.schedule(0, 1, 0) else {
            panic!("admit");
        };
        assert_eq!(bucket.epoch(), 0);
        assert!(bucket.reconfigure_burst(0, 4));
        assert_eq!(bucket.epoch(), 0, "burst change keeps epoch");

        bucket.reconfigure_cadence(0, r_fast);
        assert_eq!(bucket.epoch(), 1, "cadence change bumps epoch");
        assert!(!bucket.refund(0, ticket), "stale ticket after cadence change is no-op");
    }
}
