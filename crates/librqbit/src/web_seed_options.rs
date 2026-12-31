use std::time::Duration;

/// How the client deals with web seeds (BEP 19): how long it waits for them, how it backs off
/// from one that fails, and when it gives up on one.
///
/// The defaults suit the internet. They are fields so that a client on a slow link can be more
/// patient, and so that tests can use timers of a few milliseconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebSeedOptions {
    /// How long the server may take to answer a request: to connect and to send the head of the
    /// response. It is also the fixed part of the time that one request may take in all, see
    /// [`Self::min_rate`]. Default: 30 seconds.
    pub first_byte_timeout: Duration,

    /// How long the server may send nothing while it is sending the body of a response.
    /// Default: 30 seconds.
    pub read_timeout: Duration,

    /// The slowest transfer that is accepted, in bytes per second. A request may take
    /// [`Self::first_byte_timeout`] plus (bytes asked for / `min_rate`) in all; a server that
    /// sends a few bytes now and then, each within the read timeout, does not hold a piece for
    /// longer than that. Only time spent waiting for the server counts: waiting for the
    /// download limits and writing to disk do not. `0` turns this limit off, and then only
    /// the timeouts apply. Default: 16 KiB per second.
    pub min_rate: u64,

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

    /// The most bytes of pieces that a web seed reserves to get with one request. Consecutive
    /// pieces that lie in the same file are asked for with a single `Range` request instead of
    /// one request each: a server that is a round trip away, or that is busy with every
    /// request, gives much more that way. A run ends at the end of a file, at padding that
    /// separates two files, at a piece that holds the end of one file and the start of the next
    /// (that one is got on its own), at a file that the web seed cannot give, and at a piece that
    /// someone else has reserved, has or does not want.
    ///
    /// The pieces of a run are reserved for the web seed together, so that no peer asks for
    /// them, until it has got them: a peer can still take one over if the web seed is slow with
    /// it, as with any piece. When a request fails, the pieces that were not completed are given
    /// back and the web seed asks again. Only the piece that was being received is lost, and what
    /// the server had already sent beyond it. Bytes are written and checked piece by piece as they
    /// arrive: a bigger value does not use more memory.
    ///
    /// The time that a request may take grows with its length (see [`Self::min_rate`]). A run
    /// has at least one piece, whatever this is: `0`, or less than a piece, is one request per
    /// piece, as before this option existed.
    ///
    /// Default: 4 MiB. On loopback, a file of 64 pieces of 256 KiB took 144 ms with a request per
    /// piece, 60 ms with 1 MiB, 40 ms with 4 MiB, and 34 ms to 40 ms with more; a file of 256
    /// pieces of 16 KiB took 229 ms, 23 ms, 22 ms and 21 ms. Most of the gain is in by 4 MiB
    /// (the requests are 16 to 256 times fewer), more only holds more pieces reserved by one web
    /// seed: a slow one keeps its run from every other web seed, until a peer takes a piece over.
    pub max_batch_bytes: u64,
}

impl Default for WebSeedOptions {
    fn default() -> Self {
        Self {
            first_byte_timeout: Duration::from_secs(30),
            read_timeout: Duration::from_secs(30),
            min_rate: 16 * 1024,
            first_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(60),
            max_strikes: 3,
            idle_recheck: Duration::from_secs(5),
            max_batch_bytes: 4 << 20,
        }
    }
}
