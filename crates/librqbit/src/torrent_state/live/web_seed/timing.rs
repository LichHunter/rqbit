//! The time rules of a web seed, as plain values: they are given the durations that passed and
//! never look at a clock, so that they can be tested without waiting.

use std::time::Duration;

/// How long to wait before trying again after failures that may go away.
#[derive(Debug, Clone)]
pub(super) struct Backoff {
    first: Duration,
    max: Duration,
    failures: u32,
}

/// No wait is shorter than this, so that a failing server is never asked in a tight loop.
const SHORTEST_WAIT: Duration = Duration::from_millis(1);

impl Backoff {
    pub(super) fn new(first: Duration, max: Duration) -> Self {
        Self {
            first,
            max,
            failures: 0,
        }
    }

    /// Records a failure, and says how long to wait now: `first`, then twice that, and so on, up
    /// to `max`.
    pub(super) fn failed(&mut self) -> Duration {
        // Past this the wait is `max` for any `first` that is not absurd; stopping here keeps the
        // shift from overflowing.
        const MAX_DOUBLINGS: u32 = 31;
        let factor = 1u32 << self.failures.min(MAX_DOUBLINGS);
        self.failures = self.failures.saturating_add(1);
        self.first
            .saturating_mul(factor)
            .min(self.max)
            .max(SHORTEST_WAIT)
    }

    /// A piece came through: the next failure waits `first` again.
    pub(super) fn reset(&mut self) {
        self.failures = 0;
    }
}

/// Counts the pieces that failed their check.
#[derive(Debug, Clone)]
pub(super) struct Strikes {
    max: u32,
    count: u32,
}

impl Strikes {
    pub(super) fn new(max: u32) -> Self {
        Self { max, count: 0 }
    }

    /// Records a strike. `true` if that was the last one: the web seed is not to be used again.
    pub(super) fn add(&mut self) -> bool {
        self.count = self.count.saturating_add(1);
        self.count >= self.max.max(1)
    }

    pub(super) fn count(&self) -> u32 {
        self.count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn the_wait_doubles_with_each_failure_up_to_the_maximum() {
        let mut backoff = Backoff::new(secs(1), secs(60));
        let waits: Vec<_> = (0..9).map(|_| backoff.failed()).collect();
        assert_eq!(
            waits,
            [1, 2, 4, 8, 16, 32, 60, 60, 60].map(secs),
            "doubling, then capped"
        );
    }

    #[test]
    fn a_piece_that_comes_through_starts_the_waits_over() {
        let mut backoff = Backoff::new(secs(1), secs(60));
        assert_eq!(backoff.failed(), secs(1));
        assert_eq!(backoff.failed(), secs(2));
        backoff.reset();
        assert_eq!(backoff.failed(), secs(1));
    }

    #[test]
    fn the_wait_has_a_floor_and_never_overflows() {
        let mut backoff = Backoff::new(Duration::ZERO, secs(60));
        assert_eq!(backoff.failed(), SHORTEST_WAIT);
        // A first wait above the maximum is the maximum.
        let mut backoff = Backoff::new(secs(100), secs(60));
        assert_eq!(backoff.failed(), secs(60));
        // A very long run of failures, and a first wait that overflows when doubled.
        let mut backoff = Backoff::new(Duration::MAX, Duration::MAX);
        for _ in 0..100 {
            assert_eq!(backoff.failed(), Duration::MAX);
        }
        let mut backoff = Backoff::new(secs(1), secs(60));
        backoff.failures = u32::MAX;
        assert_eq!(backoff.failed(), secs(60));
        assert_eq!(backoff.failures, u32::MAX);
    }

    #[test]
    fn the_last_strike_is_the_one_that_counts() {
        let mut strikes = Strikes::new(3);
        assert!(!strikes.add());
        assert!(!strikes.add());
        assert!(strikes.add());
        assert_eq!(strikes.count(), 3);
        // Once over, it stays over.
        assert!(strikes.add());
    }

    #[test]
    fn one_strike_is_enough_when_the_maximum_is_one_or_zero() {
        assert!(Strikes::new(1).add());
        assert!(Strikes::new(0).add());
    }
}
