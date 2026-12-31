//! The answer to one range request, read the way the pieces of a batch need it.
//!
//! One request gets the bytes of several pieces. They are read in order and handed out in the
//! sizes that the caller wants: the bytes of one piece, then the bytes of the next. What is held
//! is the part of the body that the network gave last (a few KiB) and nothing of what came before.
//!
//! The time rules are those of a request for a single piece: the limits on waiting for the
//! first byte and between bytes, and the time that the whole request may take (see
//! [`TransferBudget`]), which is for the length of what was asked, so it grows with the batch.

use std::{ops::Range, time::Duration};

use bytes::Bytes;
use librqbit_core::lengths::ChunkInfo;
use reqwest::Response;
use url::Url;

use super::{
    FetchError, PieceError, PieceWriter, SeedState, check_answer, timing::TransferBudget,
    wait_for_server,
};
use crate::session::web_seed_http::WebSeedHttpError;

/// An open answer to a range request for a file, and how far it was read.
pub(super) struct ServerStream {
    response: Response,
    budget: TransferBudget,
    read_timeout: Duration,
    /// For the message of [`FetchError::TooSlow`]: the bytes asked for, and the time allowed.
    asked: u64,
    allowed: Duration,
    file_index: usize,
    /// Where in the file the answer starts: the start of the range that was asked.
    start_in_file: u64,
    /// The bytes that the answer holds: all that was asked for, or less (see
    /// [`check_answer`]).
    expected: u64,
    /// Bytes that the network gave.
    received: u64,
    /// Bytes that were handed out, from the start of the answer.
    delivered: u64,
    /// The part of the body that was received and not handed out yet.
    pending: Bytes,
}

impl ServerStream {
    /// Asks for `range` of the file at `url` and checks the answer. It must hold the range from
    /// its start to at least `shortest_end`.
    pub(super) async fn open(
        seed: &SeedState,
        url: &Url,
        file_index: usize,
        file_len: u64,
        range: Range<u64>,
        shortest_end: u64,
    ) -> Result<Self, FetchError> {
        let asked = range.end - range.start;
        let options = &seed.options;
        let mut budget = TransferBudget::new(options.first_byte_timeout, asked, options.min_rate);
        let allowed = budget.remaining().unwrap_or_default();
        let too_slow = |got: u64| FetchError::TooSlow {
            got,
            expected: asked,
            allowed,
        };

        let response = wait_for_server(
            &mut budget,
            options.first_byte_timeout,
            // The time limit covers the lookups of names and every hop of the redirects, not
            // only the last request. The client counts each request it sends, as it sends it,
            // so that a request that is waiting for its answer is counted, and so is one that
            // a timeout cut off.
            seed.http
                .send_range(url, range.clone(), seed.status.as_ref()),
        )
        .await
        .map_err(|failure| failure.into_error(options.first_byte_timeout, too_slow(0)))?
        .map_err(FetchError::Request)?;
        let answered_end = check_answer(
            response.status(),
            response.headers(),
            &range,
            shortest_end,
            file_len,
        )?;
        Ok(Self {
            response,
            budget,
            read_timeout: options.read_timeout,
            asked,
            allowed,
            file_index,
            start_in_file: range.start,
            expected: answered_end - range.start,
            received: 0,
            delivered: 0,
            pending: Bytes::new(),
        })
    }

    /// The entry of the file list that the answer is a part of.
    pub(super) fn file_index(&self) -> usize {
        self.file_index
    }

    /// The position in the file of the next byte to be handed out.
    pub(super) fn next_in_file(&self) -> u64 {
        self.start_in_file + self.delivered
    }

    /// Bytes that the answer still holds to be handed out.
    pub(super) fn remaining(&self) -> u64 {
        self.expected - self.delivered
    }

    /// Whether the next byte that this answer gives is the one at `position` of the file.
    pub(super) fn continues_at(&self, file_index: usize, position: u64) -> bool {
        self.file_index == file_index && self.next_in_file() == position
    }

    /// Whether the answer is inside `range` of the file: the next byte it gives is in it, or
    /// right after it.
    pub(super) fn is_reading(&self, file_index: usize, range: &Range<u64>) -> bool {
        self.file_index == file_index
            && range.start <= self.next_in_file()
            && self.next_in_file() <= range.end
    }

    fn too_slow(&self, got: u64) -> FetchError {
        FetchError::TooSlow {
            got,
            expected: self.asked,
            allowed: self.allowed,
        }
    }

    /// The next bytes of the answer, at least one and at most `max` (which is not 0). The
    /// server is waited for as long as the time rules allow.
    async fn next(&mut self, max: u64) -> Result<Bytes, FetchError> {
        if self.pending.is_empty() {
            let part = wait_for_server(&mut self.budget, self.read_timeout, self.response.chunk())
                .await
                .map_err(|failure| {
                    failure.into_error(self.read_timeout, self.too_slow(self.received))
                })?
                .map_err(|error| FetchError::Request(WebSeedHttpError::from(error).redacted()))?;
            let Some(part) = part else {
                // The body ended, and the batch is not there yet.
                return Err(FetchError::WrongLength {
                    got: self.received,
                    expected: self.expected,
                });
            };
            self.received += part.len() as u64;
            if self.received > self.expected {
                return Err(FetchError::WrongLength {
                    got: self.received,
                    expected: self.expected,
                });
            }
            self.pending = part;
        }
        let take = usize::try_from(max)
            .unwrap_or(usize::MAX)
            .min(self.pending.len());
        self.delivered += take as u64;
        Ok(self.pending.split_to(take))
    }

    /// Hands the next `len` bytes to `writer`, which writes them chunk by chunk as they come.
    pub(super) async fn pump<I: Iterator<Item = ChunkInfo>>(
        &mut self,
        mut len: u64,
        writer: &mut PieceWriter<'_, I>,
    ) -> Result<(), PieceError> {
        let file = self.file_index;
        while len > 0 {
            let bytes = self
                .next(len)
                .await
                .map_err(|error| PieceError::Fetch { file, error })?;
            len -= bytes.len() as u64;
            writer.push(&bytes).await?;
        }
        Ok(())
    }

    /// Reads and drops the next `len` bytes.
    pub(super) async fn skip(&mut self, mut len: u64) -> Result<(), FetchError> {
        while len > 0 {
            len -= self.next(len).await?.len() as u64;
        }
        Ok(())
    }

    /// Reads the answer to its end, which must come right after the last byte that was handed out:
    /// a server that sends more than it said is no good.
    pub(super) async fn finish(&mut self) -> Result<(), FetchError> {
        let mut extra = self.pending.len() as u64;
        if extra == 0 {
            let part = wait_for_server(&mut self.budget, self.read_timeout, self.response.chunk())
                .await
                .map_err(|failure| {
                    failure.into_error(self.read_timeout, self.too_slow(self.received))
                })?
                .map_err(|error| FetchError::Request(WebSeedHttpError::from(error).redacted()))?;
            extra = part.map_or(0, |part| part.len() as u64);
        }
        if self.delivered != self.expected || extra > 0 {
            return Err(FetchError::WrongLength {
                got: self.received + extra,
                expected: self.expected,
            });
        }
        Ok(())
    }
}
