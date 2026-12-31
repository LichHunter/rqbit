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

/// How long one wait for the server may take, and what it means if it takes that long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Wait {
    pub timeout: Duration,
    /// The timeout is what is left of the time that the whole request may take, not the limit
    /// for this one wait: running out means the server is too slow, not silent.
    pub budget_bound: bool,
}

/// The time that one request may take in all, so that a server that sends a trickle of bytes,
/// each within the read timeout, cannot hold a piece for ever.
///
/// The budget is `first_byte` plus the time that `expected_len` bytes take at `min_rate`.
/// What is spent is the time spent waiting for the server (the caller measures it): our own
/// waiting for the download limits and for the disk is not the server's fault.
#[derive(Debug, Clone)]
pub(super) struct TransferBudget {
    /// `None`: no limit.
    remaining: Option<Duration>,
}

impl TransferBudget {
    /// `min_rate` is in bytes per second; `0` is no limit.
    pub(super) fn new(first_byte: Duration, expected_len: u64, min_rate: u64) -> Self {
        if min_rate == 0 {
            return Self { remaining: None };
        }
        let seconds = expected_len / min_rate;
        let rest = u128::from(expected_len % min_rate);
        // `rest < min_rate`, so this is below a second.
        let nanos = rest * 1_000_000_000 / u128::from(min_rate);
        let transfer = Duration::new(seconds, u32::try_from(nanos).unwrap_or(999_999_999));
        Self {
            remaining: Some(first_byte.saturating_add(transfer)),
        }
    }

    /// The limit for the next wait, which is `limit` (the first byte timeout or the read
    /// timeout) or what is left of the budget, whichever is less.
    pub(super) fn next_wait(&self, limit: Duration) -> Wait {
        match self.remaining {
            Some(remaining) if remaining < limit => Wait {
                timeout: remaining,
                budget_bound: true,
            },
            _ => Wait {
                timeout: limit,
                budget_bound: false,
            },
        }
    }

    /// `elapsed` of the budget was used up by waiting for the server.
    pub(super) fn spend(&mut self, elapsed: Duration) {
        if let Some(remaining) = &mut self.remaining {
            *remaining = remaining.saturating_sub(elapsed);
        }
    }

    /// The time left, `None` without a limit.
    pub(super) fn remaining(&self) -> Option<Duration> {
        self.remaining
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

    #[test]
    fn the_budget_is_the_first_byte_timeout_plus_the_time_at_the_minimum_rate() {
        // 10 000 bytes at 1000 bytes per second is 10 seconds, on top of 30.
        let budget = TransferBudget::new(secs(30), 10_000, 1000);
        assert_eq!(budget.remaining(), Some(secs(40)));
        // Fractions of a second count: 1500 bytes at 1000 bytes per second.
        let budget = TransferBudget::new(secs(1), 1500, 1000);
        assert_eq!(budget.remaining(), Some(Duration::from_millis(2500)));
        // Nothing to transfer: the first byte timeout.
        let budget = TransferBudget::new(secs(5), 0, 1000);
        assert_eq!(budget.remaining(), Some(secs(5)));
    }

    #[test]
    fn a_wait_is_limited_by_the_read_timeout_until_the_budget_is_what_is_left() {
        let mut budget = TransferBudget::new(secs(30), 10_000, 1000);
        // Plenty left: the limit of the wait is the limit that was asked for.
        assert_eq!(
            budget.next_wait(secs(30)),
            Wait {
                timeout: secs(30),
                budget_bound: false
            }
        );
        budget.spend(secs(25));
        assert_eq!(budget.remaining(), Some(secs(15)));
        // Less than a read timeout left: that is the limit, and running out means "too slow".
        assert_eq!(
            budget.next_wait(secs(30)),
            Wait {
                timeout: secs(15),
                budget_bound: true
            }
        );
        // A shorter limit than what is left stays the limit.
        assert_eq!(
            budget.next_wait(secs(10)),
            Wait {
                timeout: secs(10),
                budget_bound: false
            }
        );
    }

    #[test]
    fn spending_more_than_is_left_leaves_nothing_and_a_zero_wait() {
        let mut budget = TransferBudget::new(secs(1), 0, 1000);
        budget.spend(secs(5));
        assert_eq!(budget.remaining(), Some(Duration::ZERO));
        assert_eq!(
            budget.next_wait(secs(30)),
            Wait {
                timeout: Duration::ZERO,
                budget_bound: true
            }
        );
    }

    #[test]
    fn without_a_minimum_rate_only_the_timeouts_apply() {
        let mut budget = TransferBudget::new(secs(1), u64::MAX, 0);
        assert_eq!(budget.remaining(), None);
        budget.spend(secs(1_000_000));
        assert_eq!(
            budget.next_wait(secs(30)),
            Wait {
                timeout: secs(30),
                budget_bound: false
            }
        );
    }

    #[test]
    fn huge_requests_and_tiny_rates_do_not_overflow() {
        let budget = TransferBudget::new(Duration::MAX, u64::MAX, 1);
        assert_eq!(budget.remaining(), Some(Duration::MAX));
        let budget = TransferBudget::new(secs(1), u64::MAX, u64::MAX);
        assert_eq!(budget.remaining(), Some(secs(2)));
        let budget = TransferBudget::new(secs(1), u64::MAX - 1, u64::MAX);
        assert!(budget.remaining().unwrap() < secs(2));
    }
}
