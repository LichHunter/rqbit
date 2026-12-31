use std::time::Duration;

/// How the client deals with web seeds (BEP 19): how long it waits for them, how it backs off
/// from one that fails, and when it gives up on one.
///
/// The defaults suit the internet. They are fields so that a client on a slow link can be more
/// patient, and so that tests can use timers of a few milliseconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebSeedOptions {
    /// How long the server may take to answer a request: to connect and to send the head of the
    /// response. Default: 30 seconds.
    pub first_byte_timeout: Duration,

    /// How long the server may send nothing while it is sending the body of a response.
    /// Default: 30 seconds.
    pub read_timeout: Duration,

    /// How long to wait after the first failure that may go away (a timeout, a server error, a
    /// connection that breaks). The wait doubles with each failure in a row, up to
    /// [`Self::max_backoff`], and starts over after a piece comes through. It is never shorter
    /// than a millisecond. Default: 1 second.
    pub first_backoff: Duration,

    /// The longest wait between two tries. Default: 60 seconds.
    pub max_backoff: Duration,

    /// How many pieces that fail their check a web seed may send before it is not used any more.
    /// `0` is the same as `1`. Default: 3.
    pub max_strikes: u32,

    /// How long a web seed with nothing to get waits before it looks again. It is woken at once
    /// by most of what makes a piece wanted, this covers what does not. Default: 5 seconds.
    pub idle_recheck: Duration,
}

impl Default for WebSeedOptions {
    fn default() -> Self {
        Self {
            first_byte_timeout: Duration::from_secs(30),
            read_timeout: Duration::from_secs(30),
            first_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(60),
            max_strikes: 3,
            idle_recheck: Duration::from_secs(5),
        }
    }
}
