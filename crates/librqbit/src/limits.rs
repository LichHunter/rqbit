use arc_swap::ArcSwapOption;
use governor::Quota;
use governor::clock::MonotonicClock;
use governor::state::{InMemoryState, direct::NotKeyed};
use serde::Deserialize;
use serde::Serialize;
use std::num::NonZeroU32;
use std::sync::Arc;

#[derive(Default, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct LimitsConfig {
    pub upload_bps: Option<NonZeroU32>,
    pub download_bps: Option<NonZeroU32>,
}

/// Paced by the monotonic clock, the one tokio's timers use. Not governor's default, which counts
/// CPU cycles: a suspend resets that counter on some machines, and the limiter then stops
/// refilling for as long as the counter takes to catch up, which can be days.
type RateLimiter = governor::RateLimiter<NotKeyed, InMemoryState, MonotonicClock>;

struct Limit {
    limiter: ArcSwapOption<RateLimiter>,
    current_bps: std::sync::atomic::AtomicU32,
}

impl Limit {
    fn new_inner(bps: Option<NonZeroU32>) -> Option<Arc<RateLimiter>> {
        let bps = bps?;
        Some(Arc::new(RateLimiter::direct_with_clock(
            Quota::per_second(bps),
            MonotonicClock,
        )))
    }

    fn new(bps: Option<NonZeroU32>) -> Self {
        use std::sync::atomic::AtomicU32;
        Self {
            limiter: ArcSwapOption::new(Self::new_inner(bps)),
            current_bps: AtomicU32::new(bps.map(|v| v.get()).unwrap_or(0)),
        }
    }

    async fn acquire(&self, size: NonZeroU32) -> crate::Result<()> {
        let lim = self.limiter.load().clone();
        if let Some(rl) = lim.as_ref() {
            rl.until_n_ready(size).await?;
        }
        Ok(())
    }

    fn set(&self, limit: Option<NonZeroU32>) {
        use std::sync::atomic::Ordering;
        let new = Self::new_inner(limit);
        self.limiter.swap(new);
        self.current_bps
            .store(limit.map(|v| v.get()).unwrap_or(0), Ordering::Relaxed);
    }

    fn get(&self) -> Option<NonZeroU32> {
        use std::sync::atomic::Ordering;
        NonZeroU32::new(self.current_bps.load(Ordering::Relaxed))
    }
}

pub struct Limits {
    down: Limit,
    up: Limit,
}

impl Limits {
    pub fn new(config: LimitsConfig) -> Self {
        Self {
            down: Limit::new(config.download_bps),
            up: Limit::new(config.upload_bps),
        }
    }

    pub async fn prepare_for_upload(&self, len: NonZeroU32) -> crate::Result<()> {
        self.up.acquire(len).await
    }

    pub async fn prepare_for_download(&self, len: NonZeroU32) -> crate::Result<()> {
        self.down.acquire(len).await
    }

    pub fn set_upload_bps(&self, bps: Option<NonZeroU32>) {
        self.up.set(bps);
    }

    pub fn set_download_bps(&self, bps: Option<NonZeroU32>) {
        self.down.set(bps);
    }

    pub fn get_upload_bps(&self) -> Option<NonZeroU32> {
        self.up.get()
    }

    pub fn get_download_bps(&self) -> Option<NonZeroU32> {
        self.down.get()
    }

    pub fn get_config(&self) -> LimitsConfig {
        LimitsConfig {
            upload_bps: self.get_upload_bps(),
            download_bps: self.get_download_bps(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bps(value: u32) -> Option<NonZeroU32> {
        return NonZeroU32::new(value);
    }

    #[tokio::test]
    async fn a_request_within_the_burst_is_served_at_once() {
        let limits = Limits::new(LimitsConfig {
            upload_bps: bps(16384),
            download_bps: None,
        });
        limits
            .prepare_for_upload(bps(16384).unwrap())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_request_larger_than_the_burst_is_an_error_not_a_wait() {
        let limits = Limits::new(LimitsConfig {
            upload_bps: bps(1000),
            download_bps: None,
        });
        assert!(limits.prepare_for_upload(bps(1001).unwrap()).await.is_err());
    }

    #[tokio::test]
    async fn no_limit_never_waits_and_the_limit_can_be_changed() {
        let limits = Limits::new(LimitsConfig::default());
        limits
            .prepare_for_download(bps(u32::MAX).unwrap())
            .await
            .unwrap();
        assert_eq!(limits.get_download_bps(), None);
        limits.set_download_bps(bps(5));
        assert_eq!(limits.get_download_bps(), bps(5));
        assert!(limits.prepare_for_download(bps(6).unwrap()).await.is_err());
        limits.set_download_bps(None);
        limits
            .prepare_for_download(bps(u32::MAX).unwrap())
            .await
            .unwrap();
    }
}
