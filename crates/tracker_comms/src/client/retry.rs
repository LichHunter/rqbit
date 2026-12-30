use std::{collections::HashMap, sync::Arc};

use anyhow::Context;
use parking_lot::Mutex;
use tokio::time::Instant;
use url::Url;

use crate::{TrackerFailure, TrackerRetry};

pub(super) const MAX_RETRY_ENDPOINTS: usize = 256;

#[derive(Clone, Copy, Debug)]
pub(super) enum RetryDeadline {
    Until(Instant),
    Never,
}

impl RetryDeadline {
    fn remaining(self, now: Instant) -> Option<TrackerRetry> {
        return match self {
            Self::Until(deadline) if deadline > now => {
                Some(TrackerRetry::After(deadline.duration_since(now)))
            }
            Self::Until(_) => None,
            Self::Never => Some(TrackerRetry::Never),
        };
    }

    fn merge(self, other: Self) -> Self {
        return match (self, other) {
            (Self::Until(first), Self::Until(second)) => Self::Until(first.max(second)),
            _ => Self::Never,
        };
    }
}

#[derive(Default)]
pub(super) struct RetryEntry {
    active: usize,
    pub(super) deadline: Option<RetryDeadline>,
}

pub(super) struct RetryPermit {
    retries: Arc<Mutex<HashMap<Url, RetryEntry>>>,
    endpoint: Url,
}

pub(super) fn endpoint_key(url: &Url) -> Url {
    let mut endpoint = url.clone();
    endpoint.set_fragment(None);
    return endpoint;
}

pub(super) fn suppressed(entry: &RetryEntry, now: Instant) -> Option<TrackerFailure> {
    return entry
        .deadline
        .and_then(|deadline| deadline.remaining(now))
        .map(|retry| TrackerFailure {
            reason: "endpoint request suppressed by tracker retry hint".to_owned(),
            retry: Some(retry),
        });
}

impl RetryPermit {
    pub(super) fn acquire(
        retries: &Arc<Mutex<HashMap<Url, RetryEntry>>>,
        url: &Url,
        now: Instant,
    ) -> anyhow::Result<Self> {
        let endpoint = endpoint_key(url);
        let mut entries = retries.lock();
        entries.retain(|_, entry| {
            entry.active != 0
                || entry
                    .deadline
                    .is_some_and(|deadline| deadline.remaining(now).is_some())
        });
        if let Some(failure) = entries
            .get(&endpoint)
            .and_then(|entry| suppressed(entry, now))
        {
            return Err(failure.into());
        }
        anyhow::ensure!(
            entries.contains_key(&endpoint) || entries.len() < MAX_RETRY_ENDPOINTS,
            "tracker retry guard capacity reached"
        );
        let entry = entries.entry(endpoint.clone()).or_default();
        entry.active = entry
            .active
            .checked_add(1)
            .context("too many active tracker requests")?;
        return Ok(Self {
            retries: retries.clone(),
            endpoint,
        });
    }

    pub(super) fn observe(&self, error: &anyhow::Error) {
        let Some(failure) = error.downcast_ref::<TrackerFailure>() else {
            return;
        };
        let deadline = match failure.retry {
            Some(TrackerRetry::After(delay)) if !delay.is_zero() => {
                match Instant::now().checked_add(delay) {
                    Some(deadline) => RetryDeadline::Until(deadline),
                    None => RetryDeadline::Never,
                }
            }
            Some(TrackerRetry::Never) => RetryDeadline::Never,
            _ => return,
        };
        if let Some(entry) = self.retries.lock().get_mut(&self.endpoint) {
            entry.deadline = Some(
                entry
                    .deadline
                    .map_or(deadline, |current| current.merge(deadline)),
            );
        }
    }
}

impl Drop for RetryPermit {
    fn drop(&mut self) {
        let mut entries = self.retries.lock();
        if let Some(entry) = entries.get_mut(&self.endpoint) {
            entry.active -= 1;
            if entry.active == 0 && suppressed(entry, Instant::now()).is_none() {
                entries.remove(&self.endpoint);
            }
        }
    }
}
