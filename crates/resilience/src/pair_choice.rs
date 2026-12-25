//! Pair-choice endpoint selection with decayed latency and trust scores.

use alloc::vec::Vec;

const DECAY_SPAN_MS: f64 = 8_000.0;
const INFLIGHT_CAP: u64 = 8;
const TRUST_START: u64 = 900;
const TRUST_HEALTHY: u64 = 300;

#[derive(Debug, Clone)]
struct EndpointSlot<T> {
    endpoint: T,
    lag_ewma_ms: f64,
    inflight: u64,
    trust: u64,
    last_sample_ms: u64,
    last_chosen_ms: u64,
    samples: u64,
}

impl<T> EndpointSlot<T> {
    fn new(endpoint: T) -> Self {
        Self {
            endpoint,
            lag_ewma_ms: 0.0,
            inflight: 0,
            trust: TRUST_START,
            last_sample_ms: 0,
            last_chosen_ms: 0,
            samples: 0,
        }
    }

    fn healthy(&self, trust_healthy: u64) -> bool {
        self.trust > trust_healthy
    }

    #[expect(clippy::cast_precision_loss, reason = "inflight counts fit the f64 mantissa")]
    #[expect(clippy::as_conversions, reason = "bounded inflight conversion for load scoring")]
    fn load_score(&self, trust_start: u64) -> f64 {
        let trust_share = (self.trust as f64) / (trust_start.max(1) as f64);
        (self.lag_ewma_ms.max(0.0) + 2.0) * (self.inflight as f64 + 1.0) * (1.5 - trust_share.clamp(0.0, 1.0))
    }
}

/// Recorded outcome of a completed call against a balancer slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EndpointOutcome {
    /// The call succeeded within its deadline.
    Success,
    /// The call failed or timed out.
    Failure,
}

/// Endpoint selection policy for [`PairChoiceBalancer::pick`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum PairPolicy {
    /// Redraw a colliding second index, then choose by load score with
    /// the in-flight cap escape.
    #[default]
    Current,
}

/// Chooses between two drawn endpoints by decayed lag, inflight load and trust.
#[derive(Debug, Clone)]
pub struct PairChoiceBalancer<T> {
    slots: Vec<EndpointSlot<T>>,
    rng_state: u64,
    rr_cursor: usize,
    policy: PairPolicy,
    decay_span_ms: f64,
    inflight_cap: u64,
    trust_start: u64,
    trust_healthy: u64,
}

impl<T: Clone + PartialEq> PairChoiceBalancer<T> {
    /// Creates a balancer over `endpoints` with deterministic PRNG `seed`.
    #[must_use]
    pub fn new(endpoints: Vec<T>, seed: u64) -> Self {
        Self {
            slots: endpoints.into_iter().map(EndpointSlot::new).collect(),
            rng_state: if seed == 0 { 0x243F_6A88_85A3_08D3 } else { seed },
            rr_cursor: 0,
            policy: PairPolicy::Current,
            decay_span_ms: DECAY_SPAN_MS,
            inflight_cap: INFLIGHT_CAP,
            trust_start: TRUST_START,
            trust_healthy: TRUST_HEALTHY,
        }
    }

    /// Replaces the active endpoint list, preserving lag/trust state for
    /// endpoints that remain by identity; new endpoints start fresh.
    ///
    /// Completions recorded after a replacement are credited to the slot now
    /// at that index, so callers should drain in-flight calls before swapping
    /// in a differently ordered list.
    pub fn set_endpoints(&mut self, endpoints: Vec<T>) {
        let old = core::mem::take(&mut self.slots);
        self.slots = endpoints
            .into_iter()
            .map(|endpoint| {
                old.iter()
                    .find(|slot| slot.endpoint == endpoint)
                    .cloned()
                    .unwrap_or_else(|| EndpointSlot::new(endpoint))
            })
            .collect();
    }

    /// Picks the next endpoint in strict round-robin order, incrementing its
    /// `inflight` counter exactly like [`Self::pick`].
    pub fn pick_round_robin(&mut self) -> Option<(usize, T)> {
        let len = self.slots.len();
        if len == 0 {
            return None;
        }
        let start = self.rr_cursor % len;
        let mut chosen = start;
        for offset in 0..len {
            let idx = (start + offset) % len;
            if self.slots[idx].healthy(self.trust_healthy) {
                chosen = idx;
                break;
            }
        }
        self.rr_cursor = chosen.saturating_add(1);
        let slot = self.slots.get_mut(chosen)?;
        slot.inflight = slot.inflight.saturating_add(1);
        Some((chosen, slot.endpoint.clone()))
    }

    /// Sets the lag-decay span in milliseconds.
    #[must_use] pub fn with_decay_span_ms(mut self, decay_span_ms: f64) -> Self { self.decay_span_ms = decay_span_ms.max(1.0); self }
    /// Sets the in-flight cap that escapes a preferred endpoint.
    #[must_use] pub fn with_inflight_cap(mut self, inflight_cap: u64) -> Self { self.inflight_cap = inflight_cap.max(1); self }
    /// Sets the starting/healthy-max trust score and reseeds fresh slots.
    #[must_use] pub fn with_trust_start(mut self, trust_start: u64) -> Self { self.trust_start = trust_start.max(1); for s in &mut self.slots { if s.samples == 0 { s.trust = self.trust_start; } } self }
    /// Sets the trust threshold above which an endpoint counts healthy.
    #[must_use] pub fn with_trust_healthy(mut self, trust_healthy: u64) -> Self { self.trust_healthy = trust_healthy; self }

    /// Sets the selection policy (builder style).
    #[must_use]
    pub fn with_policy(mut self, policy: PairPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Sets the selection policy.
    pub fn set_policy(&mut self, policy: PairPolicy) {
        self.policy = policy;
    }

    /// Returns the active selection policy.
    #[must_use]
    pub const fn policy(&self) -> PairPolicy {
        self.policy
    }

    /// Picks an endpoint index and clone at `now_ms`, incrementing its `inflight` counter.
    pub fn pick(&mut self, now_ms: u64) -> Option<(usize, T)> {
        let len = self.slots.len();
        if len == 0 {
            return None;
        }
        let chosen = self.pick_current(now_ms);
        let slot = self.slots.get_mut(chosen)?;
        slot.inflight = slot.inflight.saturating_add(1);
        slot.last_chosen_ms = now_ms;
        Some((chosen, slot.endpoint.clone()))
    }

    fn pick_current(&mut self, now_ms: u64) -> usize {
        let len = self.slots.len();
        match len {
            1 => 0,
            2 => self.better_of(0, 1, now_ms),
            _ => {
                let first = self.next_index(len);
                let mut second = self.next_index(len);
                let mut guard = 0_usize;
                while second == first && guard < 8 {
                    second = self.next_index(len);
                    guard = guard.saturating_add(1);
                }
                self.better_of(first, second, now_ms)
            }
        }
    }

    /// Records completion for endpoint `idx` with `elapsed_ms` and call `outcome`.
    #[expect(clippy::cast_precision_loss, reason = "millisecond counters fit the f64 mantissa in EWMA math")]
    #[expect(clippy::cast_possible_truncation, reason = "decayed trust score fits u64")]
    #[expect(clippy::cast_sign_loss, reason = "trust score is non-negative by construction")]
    #[expect(clippy::as_conversions, reason = "bounded millisecond counter conversions")]
    pub fn complete(&mut self, idx: usize, now_ms: u64, elapsed_ms: u64, outcome: EndpointOutcome) {
        let Some(slot) = self.slots.get_mut(idx) else {
            return;
        };
        slot.inflight = slot.inflight.saturating_sub(1);
        let elapsed_since_sample = now_ms.saturating_sub(slot.last_sample_ms) as f64;
        let weight = if elapsed_since_sample <= 0.0 {
            0.0
        } else {
            self.decay_span_ms / (self.decay_span_ms + elapsed_since_sample)
        };
        // A failed attempt contributes at least 1 ms of lag: a
        // connection refused in 0 ms must not look free, or the
        // load comparison keeps selecting the dead slot forever.
        let lag_ms = match outcome {
            EndpointOutcome::Success => elapsed_ms,
            EndpointOutcome::Failure => elapsed_ms.max(1),
        };
        if slot.samples == 0 {
            slot.lag_ewma_ms = lag_ms as f64;
        } else {
            slot.lag_ewma_ms = slot.lag_ewma_ms * weight + (lag_ms as f64) * (1.0 - weight);
        }
        slot.samples = slot.samples.saturating_add(1);
        slot.last_sample_ms = now_ms;
        let sample = match outcome {
            EndpointOutcome::Success => self.trust_start,
            EndpointOutcome::Failure => 0,
        };
        slot.trust = ((slot.trust as f64) * weight + (sample as f64) * (1.0 - weight)) as u64;
    }

    fn better_of(&self, a: usize, b: usize, _now_ms: u64) -> usize {
        let (preferred, other) = if self.slots[a].load_score(self.trust_start) <= self.slots[b].load_score(self.trust_start) { (a, b) } else { (b, a) };
        if self.slots[preferred].inflight >= self.inflight_cap && self.slots[other].inflight < self.slots[preferred].inflight {
            return other;
        }
        preferred
    }

    #[expect(clippy::as_conversions, reason = "bounded endpoint count conversion for the PRNG")]
    fn next_index(&mut self, bound: usize) -> usize {
        let mut x = self.rng_state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng_state = x;
        usize::try_from(x % (bound as u64)).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::{EndpointOutcome, PairChoiceBalancer};

    #[test]
    fn pair_choice_prefers_lower_lag_healthy_endpoint() {
        let mut bal = PairChoiceBalancer::new(vec!["fast", "slow"], 42);
        let (i0, _) = bal.pick(100).expect("pick 0");
        bal.complete(i0, 105, 5, EndpointOutcome::Success);
        let (i1, _) = bal.pick(110).expect("pick 1");
        bal.complete(i1, 310, 200, EndpointOutcome::Success);

        let mut fast_picks = 0_usize;
        for t in 0..10 {
            let (idx, ep) = bal.pick(400 + t).expect("pick");
            if ep == "fast" {
                fast_picks += 1;
            }
            bal.complete(idx, 405 + t, if ep == "fast" { 5 } else { 200 }, EndpointOutcome::Success);
        }
        assert!(fast_picks >= 8, "expected fast endpoint preference, got {fast_picks}");
    }

    #[test]
    fn round_robin_cycles_in_order_and_tracks_inflight() {
        use alloc::vec::Vec;

        let mut bal = PairChoiceBalancer::new(vec!["a", "b", "c"], 1);
        let seq: Vec<&str> = (0..5)
            .map(|i| {
                let (idx, ep) = bal.pick_round_robin().expect("rr pick");
                bal.complete(idx, 100 + i, 5, EndpointOutcome::Success);
                ep
            })
            .collect();
        assert_eq!(seq, ["a", "b", "c", "a", "b"]);
        bal.set_endpoints(vec!["only"]);
        let (idx, ep) = bal.pick_round_robin().expect("rr after reset");
        assert_eq!((idx, ep), (0, "only"));
        assert!(PairChoiceBalancer::<&str>::new(vec![], 1).pick_round_robin().is_none());
    }

    #[test]
    fn first_sample_seeds_lag_and_snapshot_preserves_state() {
        let mut bal = PairChoiceBalancer::new(vec!["slow", "fast"], 3);
        let (slow_idx, slow_ep) = loop {
            let picked = bal.pick(100).expect("pick");
            if picked.1 == "slow" {
                break picked;
            }
            bal.complete(picked.0, 101, 5, EndpointOutcome::Success);
        };
        assert_eq!(slow_ep, "slow");
        bal.complete(slow_idx, 300, 200, EndpointOutcome::Success);
        bal.set_endpoints(vec!["slow", "fast"]);
        let (_, preferred) = bal.pick(400).expect("pick after snapshot");
        assert_eq!(preferred, "fast");
    }

    #[test]
    fn round_robin_skips_unhealthy_endpoints() {
        let mut bal = PairChoiceBalancer::new(vec!["bad", "good"], 5);
        let mut now = 100_u64;
        for _ in 0..6 {
            let (idx, ep) = bal.pick_round_robin().expect("rr pick");
            let outcome = if ep == "bad" {
                EndpointOutcome::Failure
            } else {
                EndpointOutcome::Success
            };
            bal.complete(idx, now, 5, outcome);
            now += 10_000;
        }
        for _ in 0..3 {
            let (_, ep) = bal.pick_round_robin().expect("rr pick");
            assert_eq!(ep, "good");
        }
    }
}
