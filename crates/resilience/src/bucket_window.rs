//! Fixed-bucket sliding time window for `#![no_std]` resilience counters.

use alloc::vec;
use alloc::vec::Vec;

/// Fixed-size sliding time window over `N` buckets of `bucket_ms` milliseconds each.
#[derive(Debug, Clone)]
pub struct BucketWindow<B> {
    buckets: Vec<B>,
    bucket_ms: u64,
    cursor: usize,
    cursor_tick: u64,
    started: bool,
}

impl<B: Default + Clone> BucketWindow<B> {
    /// Creates a window with `size` buckets of `bucket_ms` milliseconds each.
    #[must_use]
    pub fn new(size: usize, bucket_ms: u64) -> Self {
        Self {
            buckets: vec![B::default(); size.max(1)],
            bucket_ms: bucket_ms.max(1),
            cursor: 0,
            cursor_tick: 0,
            started: false,
        }
    }

    /// Returns the number of buckets in the window.
    #[must_use]
    pub fn len(&self) -> usize {
        self.buckets.len()
    }

    /// Returns `true` if the window has zero buckets (never `true` after `new`).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }

    /// Updates the current bucket at `now_ms` with `update`.
    pub fn record_current<F>(&mut self, now_ms: u64, update: F)
    where
        F: FnOnce(&mut B),
    {
        self.advance(now_ms);
        if let Some(bucket) = self.buckets.get_mut(self.cursor) {
            update(bucket);
        }
    }

    /// Folds every bucket whose tick is still inside the window as of `now_ms`.
    pub fn fold_live<F>(&mut self, now_ms: u64, mut fold: F)
    where
        F: FnMut(&B),
    {
        if !self.started {
            for bucket in &self.buckets {
                fold(bucket);
            }
            return;
        }
        let count = u64::try_from(self.buckets.len()).unwrap_or(0);
        let now_tick = now_ms / self.bucket_ms;
        for (index, bucket) in self.buckets.iter().enumerate() {
            let index_tick = u64::try_from(index).unwrap_or(0);
            let steps_back = (u64::try_from(self.cursor).unwrap_or(0) + count - index_tick) % count;
            let bucket_tick = self.cursor_tick.saturating_sub(steps_back);
            if now_tick.saturating_sub(bucket_tick) < count {
                fold(bucket);
            }
        }
    }

    fn advance(&mut self, now_ms: u64) {
        let count = u64::try_from(self.buckets.len()).unwrap_or(0);
        let tick = now_ms / self.bucket_ms;
        if !self.started {
            self.cursor_tick = tick;
            self.cursor = usize::try_from(tick % count).unwrap_or(0);
            self.started = true;
            return;
        }
        if tick <= self.cursor_tick {
            return;
        }
        let elapsed = tick - self.cursor_tick;
        if elapsed >= count {
            for slot in &mut self.buckets {
                *slot = B::default();
            }
            self.cursor = usize::try_from(tick % count).unwrap_or(0);
        } else {
            let mut stepped = 0_u64;
            while stepped < elapsed {
                self.cursor = (self.cursor + 1) % self.buckets.len();
                if let Some(slot) = self.buckets.get_mut(self.cursor) {
                    *slot = B::default();
                }
                self.cursor_tick = self.cursor_tick.saturating_add(1);
                stepped = stepped.saturating_add(1);
            }
            return;
        }
        self.cursor_tick = tick;
    }
}

#[cfg(test)]
mod tests {
    use super::BucketWindow;

    #[test]
    fn expires_old_buckets_and_aggregates_valid_ones() {
        let mut win: BucketWindow<u64> = BucketWindow::new(4, 100);
        win.record_current(0, |b| *b += 3);
        win.record_current(150, |b| *b += 5);
        let mut sum = 0;
        win.fold_live(200, |b| sum += *b);
        assert_eq!(sum, 8);

        let mut after_expiry = 0;
        win.fold_live(600, |b| after_expiry += *b);
        assert_eq!(after_expiry, 0);
    }
}
