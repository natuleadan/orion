//! Per-connection reusable deadline timer.

use std::time::Duration;

/// Reusable per-connection deadline timer for header reads.
///
/// One `Sleep` is allocated on first use and re-armed with `reset` for every
/// later header read, so keep-alive traffic pays one timer registration per
/// connection instead of one per request.
pub(crate) struct HeaderTimer {
    pub(crate) sleep: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    #[cfg(test)]
    pub(crate) allocations: usize,
    #[cfg(test)]
    pub(crate) armed_calls: usize,
}

impl HeaderTimer {
    /// Creates an unarmed timer slot.
    pub(crate) const fn new() -> Self {
        Self {
            sleep: None,
            #[cfg(test)]
            allocations: 0,
            #[cfg(test)]
            armed_calls: 0,
        }
    }

    /// Returns a re-armed sleep future for `budget`, allocating once.
    pub(super) fn armed(&mut self, budget: Duration) -> std::pin::Pin<&mut tokio::time::Sleep> {
        #[cfg(test)]
        {
            self.armed_calls += 1;
        }
        let deadline = tokio::time::Instant::now() + budget;
        #[cfg(test)]
        let allocations = &mut self.allocations;
        let sleep = self.sleep.get_or_insert_with(|| {
            #[cfg(test)]
            {
                *allocations += 1;
            }
            Box::pin(tokio::time::sleep_until(deadline))
        });
        sleep.as_mut().reset(deadline);
        sleep.as_mut()
    }
}
