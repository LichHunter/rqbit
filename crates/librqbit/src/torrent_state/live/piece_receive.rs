use std::{ops::ControlFlow, sync::atomic::Ordering, time::Duration};

use anyhow::Context;
use buffers::ByteBuf;
use librqbit_core::lengths::ChunkInfo;
use parking_lot::RwLockReadGuard;
use peer_binary_protocol::Piece;
use tracing::{debug, error, trace, warn};

use crate::{
    chunk_tracker::ChunkMarkingResult, piece_verifier::VerifyError, type_aliases::PeerHandle,
};

use super::{
    PeerHandler, TorrentStateLive,
    peer::{RemoveInflightRequestResult, stats::atomic::PeerCountersAtomic as AtomicPeerCounters},
};

impl PeerHandler {
    pub(super) async fn on_received_piece(&self, piece: Piece<ByteBuf<'_>>) -> anyhow::Result<()> {
        let chunk_info = self.validate_received_piece(&piece)?;

        // Peer chunk/byte counters.
        self.counters
            .fetched_bytes
            .fetch_add(piece.len() as u64, Ordering::Relaxed);
        self.counters.fetched_chunks.fetch_add(1, Ordering::Relaxed);

        if !self.take_inflight_chunk(&piece, &chunk_info)? {
            return Ok(());
        }

        // This one is used to calculate download speed.
        self.state
            .stats
            .fetched_bytes
            .fetch_add(piece.len() as u64, Ordering::Relaxed);
        self.state
            .session_stats
            .counters
            .fetched_bytes
            .fetch_add(piece.len() as u64, Ordering::Relaxed);

        let outcome = self
            .state
            .shared
            .spawner
            .block_in_place_with_semaphore(|| {
                write_to_disk(&self.state, self.addr, &self.counters, &piece, &chunk_info)
            })
            .await
            .with_context(|| format!("error processing received chunk {chunk_info:?}"))?;
        // The peer does not need to know: the chunk it sent is not one that anyone wants now.
        trace!(?outcome, "chunk from a peer processed");

        Ok(())
    }

    fn validate_received_piece(&self, piece: &Piece<ByteBuf<'_>>) -> anyhow::Result<ChunkInfo> {
        let piece_index = self
            .state
            .lengths
            .validate_piece_index(piece.index)
            .with_context(|| format!("peer sent an invalid piece {}", piece.index))?;
        match self.state.lengths.chunk_info_from_received_data(
            piece_index,
            piece.begin,
            piece.len().try_into().context("bug")?,
        ) {
            Some(i) => Ok(i),
            None => {
                anyhow::bail!("peer sent us an invalid piece {:?}", piece,);
            }
        }
    }

    /// Whether the chunk was asked for and should be processed.
    fn take_inflight_chunk(
        &self,
        piece: &Piece<ByteBuf<'_>>,
        chunk_info: &ChunkInfo,
    ) -> anyhow::Result<bool> {
        self.state
            .peers
            .with_live_mut(self.addr, "inflight_requests.remove", |h| {
                match h.remove_inflight_request(chunk_info) {
                    RemoveInflightRequestResult::Expected => Ok(true),
                    RemoveInflightRequestResult::LateCanceled => {
                        trace!(?piece, "peer sent us a chunk we did not ask for");
                        Ok(false)
                    }
                    RemoveInflightRequestResult::Unexpected => anyhow::bail!(
                        "peer sent us a piece we did not ask. Inflight requests: {:?}. Got: {:?}",
                        h.inflight_requests_debug(),
                        piece,
                    ),
                }
            })
            .context("peer not found")?
    }
}

/// The piece that was just completed did not match its hash.
///
/// Whoever sent it is to blame: a peer is disconnected, a web seed gets a strike.
#[derive(Debug, thiserror::Error)]
#[error("i am probably a bogus peer. dying.")]
pub(super) struct CorruptPiece;

/// What became of a chunk that was handed to [`write_to_disk`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub(super) enum WriteOutcome {
    /// The piece was `addr`'s: the chunk is written, and if it was the last one the piece is
    /// checked.
    Accepted,
    /// The piece is not `addr`'s any more (someone stole it) or is done (someone else completed
    /// it): the chunk is dropped and nothing was written. Whoever sends the chunk should stop
    /// getting the piece.
    NotOurs,
}

pub(super) fn write_to_disk(
    state: &TorrentStateLive,
    addr: PeerHandle,
    counters: &AtomicPeerCounters,
    piece: &Piece<ByteBuf<'_>>,
    chunk_info: &ChunkInfo,
) -> anyhow::Result<WriteOutcome> {
    write_to_disk_counting(state, addr, counters, piece, chunk_info, || {})
}

/// [`write_to_disk`], which calls `on_ours` once it is known that the chunk is wanted (the piece
/// is `addr`'s) and before anything is written. This is the place to count the bytes of a chunk
/// that is accepted and only of those: counted after the write, they would trail the
/// completion of the torrent that the write of the last chunk can cause.
pub(super) fn write_to_disk_counting(
    state: &TorrentStateLive,
    addr: PeerHandle,
    counters: &AtomicPeerCounters,
    piece: &Piece<ByteBuf<'_>>,
    chunk_info: &ChunkInfo,
    on_ours: impl FnOnce(),
) -> anyhow::Result<WriteOutcome> {
    let index = piece.index;

    let ppl_guard = match lock_piece_for_write(state, addr, piece, chunk_info)? {
        ControlFlow::Continue(guard) => guard,
        ControlFlow::Break(()) => return Ok(WriteOutcome::NotOurs),
    };
    on_ours();

    // While we hold per piece lock, noone can steal it.
    // So we can proceed writing knowing that the piece is ours now and will still be by the time
    // the write is finished.
    //

    if !cfg!(feature = "_disable_disk_write_net_benchmark") {
        match state.file_ops().write_chunk(addr, piece, chunk_info) {
            Ok(()) => {}
            Err(e) => {
                error!(
                    id = state.shared.id,
                    info_hash = ?state.shared.info_hash,
                    "FATAL: error writing chunk to disk: {e:#}"
                );
                return state.on_fatal_error(e).map(|()| WriteOutcome::Accepted);
            }
        };
    }

    let full_piece_download_time = mark_chunk_downloaded(state, piece, chunk_info)?;

    // We don't care about per piece lock anymore, as it's removed from inflight pieces.
    // It shouldn't impact perf anyway, but dropping just in case.
    drop(ppl_guard);

    let full_piece_download_time = match full_piece_download_time {
        Some(t) => t,
        None => return Ok(WriteOutcome::Accepted),
    };

    let checked = match state.file_ops().check_piece(chunk_info.piece_index) {
        // The torrent contradicts itself: this piece is right under one format and
        // wrong under the other. Fetching it again can't help, stop the torrent.
        Err(e)
            if matches!(
                e.downcast_ref::<VerifyError>(),
                Some(VerifyError::HybridInconsistent { .. })
            ) =>
        {
            error!(
                id = state.shared.id,
                info_hash = ?state.shared.info_hash,
                "FATAL: {e:#}"
            );
            return state.on_fatal_error(e).map(|()| WriteOutcome::Accepted);
        }
        other => other.with_context(|| format!("error checking piece={index}"))?,
    };
    match checked {
        true => record_verified_piece(state, addr, counters, chunk_info, full_piece_download_time)?,
        false => return reject_corrupt_piece(state, addr, chunk_info),
    };
    Ok(WriteOutcome::Accepted)
}

/// If someone stole the piece by now, `Break`.
/// However if they didn't, don't let them steal it while we are writing.
/// So that by the time we are done writing AND if it was the last piece,
/// we can actually checksum etc.
/// Otherwise it might get into some weird state.
fn lock_piece_for_write<'a>(
    state: &'a TorrentStateLive,
    addr: PeerHandle,
    piece: &Piece<ByteBuf<'_>>,
    chunk_info: &ChunkInfo,
) -> anyhow::Result<ControlFlow<(), Option<RwLockReadGuard<'a, ()>>>> {
    let g = state.lock_read("check_steal");

    let ppl = state
        .per_piece_locks
        .get(piece.index as usize)
        .map(|l| l.read());

    match g.get_pieces()?.get_inflight(chunk_info.piece_index) {
        Some(inflight) if inflight.peer == addr => {}
        Some(inflight) => {
            debug!(
                "in-flight piece {} was stolen by {}, ignoring",
                chunk_info.piece_index, inflight.peer
            );
            return Ok(ControlFlow::Break(()));
        }
        None => {
            debug!(
                "in-flight piece {} not found. it was probably completed by someone else",
                chunk_info.piece_index
            );
            return Ok(ControlFlow::Break(()));
        }
    };

    Ok(ControlFlow::Continue(ppl))
}

/// The time it took to download the whole piece, if this chunk completed it.
fn mark_chunk_downloaded(
    state: &TorrentStateLive,
    piece: &Piece<ByteBuf<'_>>,
    chunk_info: &ChunkInfo,
) -> anyhow::Result<Option<Duration>> {
    let mut g = state.lock_write("mark_chunk_downloaded");
    let chunk_marking_result = g.get_pieces_mut()?.mark_chunk_downloaded(piece);
    trace!(?piece, chunk_marking_result=?chunk_marking_result);

    match chunk_marking_result {
        Some(ChunkMarkingResult::Completed) => {
            trace!("piece={} done, will write and checksum", piece.index);
            // Remove from inflight to prevent others from stealing it during hash check.
            Ok(g.get_pieces_mut()?.take_inflight(chunk_info.piece_index))
        }
        Some(ChunkMarkingResult::PreviouslyCompleted) => {
            // TODO: we might need to send cancellations here.
            debug!("piece={} was done by someone else, ignoring", piece.index);
            Ok(None)
        }
        Some(ChunkMarkingResult::NotCompleted) => Ok(None),
        None => {
            anyhow::bail!(
                "bogus data received: {:?}, cannot map this to a chunk, dropping peer",
                piece
            );
        }
    }
}

fn record_verified_piece(
    state: &TorrentStateLive,
    addr: PeerHandle,
    counters: &AtomicPeerCounters,
    chunk_info: &ChunkInfo,
    full_piece_download_time: Duration,
) -> anyhow::Result<()> {
    {
        let mut g = state.lock_write("mark_piece_downloaded");
        g.get_pieces_mut()?
            .mark_piece_hash_ok(chunk_info.piece_index);
    }

    // Global piece counters.
    let piece_len = state.lengths.piece_length(chunk_info.piece_index) as u64;
    state
        .stats
        .downloaded_and_checked_bytes
        // This counter is used to compute "is_finished", so using
        // stronger ordering.
        .fetch_add(piece_len, Ordering::Release);
    state
        .stats
        .downloaded_and_checked_pieces
        // This counter is used to compute "is_finished", so using
        // stronger ordering.
        .fetch_add(1, Ordering::Release);
    state
        .stats
        .have_bytes
        .fetch_add(piece_len, Ordering::Relaxed);
    #[allow(clippy::cast_possible_truncation)]
    state.stats.total_piece_download_ms.fetch_add(
        full_piece_download_time.as_millis() as u64,
        Ordering::Relaxed,
    );

    // Per-peer piece counters.
    counters.on_piece_completed(piece_len, full_piece_download_time);
    state.peers.reset_peer_backoff(addr);

    trace!(
        piece = chunk_info.piece_index.get(),
        "successfully downloaded and verified"
    );

    state.on_piece_completed(chunk_info.piece_index)?;

    state.transmit_haves(chunk_info.piece_index);
    Ok(())
}

fn reject_corrupt_piece(
    state: &TorrentStateLive,
    addr: PeerHandle,
    chunk_info: &ChunkInfo,
) -> anyhow::Result<WriteOutcome> {
    let index = chunk_info.piece_index.get();
    warn!(
        id = state.shared.id,
        info_hash = ?state.shared.info_hash,
        ?addr,
        "checksum for piece={} did not validate. disconnecting peer.", index
    );
    state
        .lock_write("mark_piece_broken")
        .get_pieces_mut()?
        .mark_piece_hash_failed(chunk_info.piece_index);
    state.new_pieces_notify.notify_waiters();
    Err(CorruptPiece.into())
}
