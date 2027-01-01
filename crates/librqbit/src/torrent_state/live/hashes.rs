//! BEP 52 hash messages: serving the merkle tree of our files to peers, and fetching the piece
//! layers that a torrent lacks.
//!
//! - [`LayerFetch`] plans what to ask for. A file's piece layer is cut into runs of up to 512
//!   hashes (the most a request should ask for); each run is requested with the proof up to the
//!   file's `pieces root`, so that an answer is checked on its own, without trusting what came
//!   before it. A run is handed to one peer at a time, and goes back in the queue when that
//!   peer rejects it, fails to answer, sends bad hashes or goes away.
//! - [`TorrentStateLive::answer_hash_request`] makes the `hashes` message for a request, or says
//!   why it can't (the reason is a `hash reject`). Hashes of the piece layer come from the layer
//!   (from the `.torrent`, or fetched and verified). Leaf hashes are computed from the pieces we
//!   have, read from disk; the proof above the piece layer comes from the layer.

#![allow(clippy::needless_return)]

use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    num::NonZeroU32,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::Context;
use buffers::ByteBuf;
use librqbit_core::{
    lengths::ValidPieceIndex,
    merkle::{self, Hash, HashSlice, ProofError},
};
use peer_binary_protocol::{HashRequest, Hashes, MAX_HASH_REQUEST_LENGTH, Message};
use tracing::{debug, error, info, trace, warn};

use crate::{
    peer_connection::WriterRequest,
    piece_layers::PieceLayerStore,
    piece_verifier::{PieceVerifier, V2DataFile, V2Verifier, VerifyError},
    session::TorrentIdOrHash,
};

use super::{PeerHandler, TorrentStateLive};

/// The most requests for hashes we have outstanding with one peer.
pub(super) const MAX_OUTSTANDING_HASH_REQUESTS_PER_PEER: usize = 4;

/// How long a peer may sit on a hash request before the run goes to somebody else.
pub(super) const HASH_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a peer's bitfield is waited for before it is asked for hashes without one: a peer
/// that has no pieces sends none.
const BITFIELD_WAIT: Duration = Duration::from_secs(1);

/// How long a peer that rejected (or ignored) a run is left out of asking for it again.
const RETRY_PEER_AFTER: Duration = Duration::from_secs(60);

/// The most hash requests from one peer that we work on at once, while we let it download
/// (unchoked) and while we choke it. The spec allows a separate, tighter limit for choked peers.
pub(super) const MAX_SERVED_HASH_REQUESTS_UNCHOKED: usize = 16;
pub(super) const MAX_SERVED_HASH_REQUESTS_CHOKED: usize = 4;

#[derive(Debug)]
enum ChunkState {
    Idle,
    Pending { peer: SocketAddr },
    Done,
}

#[derive(Debug)]
struct ChunkFetch {
    state: ChunkState,
    /// Peers that did not give this run, and when, so that they are not asked again at once.
    failed: HashMap<SocketAddr, Instant>,
}

/// The layer of one file (or of all the files that have this `pieces root`) being fetched.
#[derive(Debug)]
struct RootFetch {
    root: Hash,
    /// The piece of the torrent where the first file with this root starts.
    first_piece: u32,
    layer_len: usize,
    /// Hashes per request: `min(512, next_power_of_two(layer_len))`.
    chunk_len: u32,
    base_layer: u32,
    proof_layers: u32,
    leaf_count: u64,
    chunks: Vec<ChunkFetch>,
    /// The layer, as the runs arrive.
    slots: Vec<Hash>,
}

impl RootFetch {
    /// The index in the layer of the first hash of `chunk`.
    fn start_of(&self, chunk: usize) -> u32 {
        return u32::try_from(chunk)
            .ok()
            .and_then(|chunk| chunk.checked_mul(self.chunk_len))
            .expect("a layer has fewer than 2^32 hashes");
    }

    fn request(&self, chunk: usize) -> HashRequest {
        return HashRequest {
            pieces_root: self.root,
            base_layer: self.base_layer,
            index: self.start_of(chunk),
            length: self.chunk_len,
            proof_layers: self.proof_layers,
        };
    }

    /// The pieces of the torrent that `chunk` covers.
    fn pieces_of(&self, chunk: usize) -> std::ops::Range<u32> {
        let start = self.start_of(chunk);
        let end = (start + self.chunk_len).min(u32::try_from(self.layer_len).unwrap_or(u32::MAX));
        return self.first_piece + start..self.first_piece + end;
    }

    fn chunk_of(&self, request: &HashRequest) -> Option<usize> {
        let expected = self.request(0);
        if request.pieces_root != self.root
            || request.base_layer != expected.base_layer
            || request.length != expected.length
            || request.proof_layers != expected.proof_layers
            || !request.index.is_multiple_of(self.chunk_len)
        {
            return None;
        }
        let chunk = (request.index / self.chunk_len) as usize;
        return (chunk < self.chunks.len()).then_some(chunk);
    }
}

#[derive(thiserror::Error, Debug, PartialEq, Eq)]
pub(super) enum FetchError {
    #[error("the hashes do not prove the layer: {0}")]
    BadProof(#[from] ProofError),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum HashesOutcome {
    /// The run was verified and kept; more are needed.
    Stored,
    /// The last run came in: this is the whole layer of the file, which still has to be
    /// checked against the root by whoever stores it.
    Complete { root: Hash, layer: Vec<Hash> },
    /// The answer was good but is not wanted: nobody is waiting for it from this peer.
    Unexpected,
}

/// What to fetch from peers, and who has been asked for what.
#[derive(Debug, Default)]
pub(super) struct LayerFetch {
    roots: Vec<RootFetch>,
}

impl LayerFetch {
    /// The plan for the layers `store` lacks. `files` are the files of the torrent with data.
    pub fn new(store: &PieceLayerStore, files: &[V2DataFile]) -> Self {
        let piece_len = store.piece_length();
        let mut roots = Vec::new();
        for entry in store.entries().iter().filter(|e| e.layer().is_none()) {
            let Some(first_piece) = files
                .iter()
                .find(|file| &file.root == entry.root())
                .map(|file| file.first_piece)
            else {
                continue;
            };
            let layer_len = entry.layer_len();
            let chunk_len = u32::try_from(layer_len.next_power_of_two())
                .unwrap_or(u32::MAX)
                .min(MAX_HASH_REQUEST_LENGTH);
            let base_layer = entry.piece_height();
            let height = entry.tree_height();
            debug_assert!(height > base_layer, "{piece_len}");
            roots.push(RootFetch {
                root: *entry.root(),
                first_piece,
                layer_len,
                chunk_len,
                base_layer,
                // As many proof layers as there are above the base layer, so that the root
                // follows from an answer alone.
                proof_layers: height - base_layer - 1,
                leaf_count: entry.leaf_count(),
                chunks: (0..layer_len.div_ceil(chunk_len as usize))
                    .map(|_| ChunkFetch {
                        state: ChunkState::Idle,
                        failed: HashMap::new(),
                    })
                    .collect(),
                slots: vec![[0; 32]; layer_len],
            });
        }
        return Self { roots };
    }

    /// Whether every layer has been fetched.
    #[cfg(test)]
    pub fn is_done(&self) -> bool {
        return self.roots.is_empty();
    }

    /// The next run to ask `peer` for, if there is one it can be asked. A run of pieces that
    /// `peer_has_any` says the peer has is preferred: the spec obliges such a peer to answer.
    /// Otherwise any run that is free goes to the peer.
    pub fn next_request(
        &mut self,
        peer: SocketAddr,
        now: Instant,
        peer_has_any: impl Fn(std::ops::Range<u32>) -> bool,
    ) -> Option<HashRequest> {
        let mut preferred = None;
        let mut fallback = None;
        'search: for (root_index, root) in self.roots.iter().enumerate() {
            for (chunk_index, chunk) in root.chunks.iter().enumerate() {
                if !matches!(chunk.state, ChunkState::Idle) {
                    continue;
                }
                if chunk
                    .failed
                    .get(&peer)
                    .is_some_and(|at| now.duration_since(*at) < RETRY_PEER_AFTER)
                {
                    continue;
                }
                if peer_has_any(root.pieces_of(chunk_index)) {
                    preferred = Some((root_index, chunk_index));
                    break 'search;
                }
                fallback.get_or_insert((root_index, chunk_index));
            }
        }
        return self.assign(peer, preferred.or(fallback));
    }

    fn assign(&mut self, peer: SocketAddr, chosen: Option<(usize, usize)>) -> Option<HashRequest> {
        let (root_index, chunk_index) = chosen?;
        let root = &mut self.roots[root_index];
        root.chunks[chunk_index].state = ChunkState::Pending { peer };
        return Some(root.request(chunk_index));
    }

    /// An answer from `peer`. It is checked against the root of the file: a wrong one is an
    /// error, and the run goes back to the queue.
    pub fn on_hashes(
        &mut self,
        peer: SocketAddr,
        now: Instant,
        request: &HashRequest,
        hashes: &[Hash],
    ) -> Result<HashesOutcome, FetchError> {
        let Some((root_index, chunk_index)) = self.find(request) else {
            return Ok(HashesOutcome::Unexpected);
        };
        let root = &mut self.roots[root_index];
        if !matches!(root.chunks[chunk_index].state, ChunkState::Pending { peer: p } if p == peer) {
            return Ok(HashesOutcome::Unexpected);
        }
        let slice = HashSlice {
            base_layer: request.base_layer,
            index: u64::from(request.index),
            length: request.length,
            proof_layers: request.proof_layers,
        };
        if let Err(error) = merkle::verify_slice(&slice, root.leaf_count, hashes, &root.root) {
            let chunk = &mut root.chunks[chunk_index];
            chunk.state = ChunkState::Idle;
            chunk.failed.insert(peer, now);
            return Err(error.into());
        }
        // The hashes past the end of the layer are padding.
        let start = request.index as usize;
        let end = (start + request.length as usize).min(root.layer_len);
        root.slots[start..end].copy_from_slice(&hashes[..end - start]);
        root.chunks[chunk_index].state = ChunkState::Done;
        if root
            .chunks
            .iter()
            .all(|chunk| matches!(chunk.state, ChunkState::Done))
        {
            let done = self.roots.swap_remove(root_index);
            return Ok(HashesOutcome::Complete {
                root: done.root,
                layer: done.slots,
            });
        }
        return Ok(HashesOutcome::Stored);
    }

    /// `peer` rejected, or did not answer, `request`: another peer may be asked, and this one
    /// is left out for a while.
    pub fn on_failed(&mut self, peer: SocketAddr, now: Instant, request: &HashRequest) {
        let Some((root_index, chunk_index)) = self.find(request) else {
            return;
        };
        let chunk = &mut self.roots[root_index].chunks[chunk_index];
        if matches!(chunk.state, ChunkState::Pending { peer: p } if p == peer) {
            chunk.state = ChunkState::Idle;
            chunk.failed.insert(peer, now);
        }
    }

    /// The connection to `peer` is gone: what it was asked for is free again.
    pub fn release_peer(&mut self, peer: SocketAddr) {
        for chunk in self
            .roots
            .iter_mut()
            .flat_map(|root| root.chunks.iter_mut())
        {
            if matches!(chunk.state, ChunkState::Pending { peer: p } if p == peer) {
                chunk.state = ChunkState::Idle;
            }
        }
    }

    /// How many runs are out with `peer`.
    #[cfg(test)]
    fn pending_of(&self, peer: SocketAddr) -> usize {
        return self
            .roots
            .iter()
            .flat_map(|root| &root.chunks)
            .filter(|chunk| matches!(chunk.state, ChunkState::Pending { peer: p } if p == peer))
            .count();
    }

    fn find(&self, request: &HashRequest) -> Option<(usize, usize)> {
        return self.roots.iter().enumerate().find_map(|(index, root)| {
            return root.chunk_of(request).map(|chunk| (index, chunk));
        });
    }
}

/// Why a hash request is answered with a `hash reject`.
#[derive(thiserror::Error, Debug)]
pub(crate) enum HashRejection {
    #[error("{0}")]
    Invalid(String),
    #[error("no file of this torrent has that pieces root")]
    UnknownRoot,
    #[error("only the leaf layer and the piece layer are served, not layer {0}")]
    UnsupportedBaseLayer(u32),
    #[error("the request is for the padding at the end of the file only")]
    OnlyPadding,
    #[error("we do not have the piece layer of that file")]
    NoPieceLayer,
    #[error("we do not have the pieces that the leaf hashes need")]
    PieceMissing,
    #[error("could not compute the hashes: {0:#}")]
    Failed(anyhow::Error),
}

impl TorrentStateLive {
    /// The hashes that answer `request`: the base layer, then the uncles. Reads from disk for a
    /// request of leaf hashes, so it must not run on the async threads.
    pub(crate) fn answer_hash_request(
        &self,
        request: &HashRequest,
    ) -> Result<Vec<Hash>, HashRejection> {
        request
            .validate()
            .map_err(|e| HashRejection::Invalid(e.to_string()))?;
        let verifier = self
            .metadata()
            .verifier
            .v2()
            .ok_or_else(|| HashRejection::Invalid("the torrent has no v2 part".to_owned()))?;
        let candidates: Vec<&V2DataFile> = verifier
            .files()
            .iter()
            .filter(|file| file.root == request.pieces_root)
            .collect();
        let first = *candidates.first().ok_or(HashRejection::UnknownRoot)?;
        let slice = HashSlice {
            base_layer: request.base_layer,
            index: u64::from(request.index),
            length: request.length,
            proof_layers: request.proof_layers,
        };
        let leaf_count = first.len.div_ceil(merkle::BLOCK_SIZE as u64);
        merkle::check_slice(&slice, leaf_count)
            .map_err(|e| HashRejection::Invalid(e.to_string()))?;
        if slice.index >= merkle::nodes_at_level(leaf_count, slice.base_layer) {
            return Err(HashRejection::OnlyPadding);
        }
        let piece_length = verifier.piece_length();
        let piece_height = (piece_length / merkle::BLOCK_SIZE as u64).trailing_zeros();

        // The piece layer: from the layer, whatever we have of the pieces.
        if first.has_layer(piece_length) && slice.base_layer == piece_height {
            let tree = verifier
                .layers()
                .tree(&request.pieces_root)
                .ok_or(HashRejection::NoPieceLayer)?;
            return merkle::hashes_for_slice(&slice, leaf_count, |level, index| {
                return tree.node(level, index);
            })
            .map_err(|e| HashRejection::Invalid(e.to_string()));
        }
        if slice.base_layer != 0 {
            return Err(HashRejection::UnsupportedBaseLayer(slice.base_layer));
        }
        return self.answer_leaf_request(verifier, &candidates, &slice, leaf_count);
    }

    /// Leaf hashes, from the pieces of the file that we have.
    fn answer_leaf_request(
        &self,
        verifier: &V2Verifier,
        candidates: &[&V2DataFile],
        slice: &HashSlice,
        leaf_count: u64,
    ) -> Result<Vec<Hash>, HashRejection> {
        let piece_length = verifier.piece_length();
        let blocks_per_piece = piece_length / merkle::BLOCK_SIZE as u64;
        let last_leaf = (slice.index + u64::from(slice.length)).min(leaf_count) - 1;
        let too_big = |_| HashRejection::Invalid("the file has too many pieces".to_owned());
        let pieces = usize::try_from(slice.index / blocks_per_piece).map_err(too_big)?
            ..=usize::try_from(last_leaf / blocks_per_piece).map_err(too_big)?;

        // One of the files with this root that has all the pieces needed.
        let file = {
            let locked = self.lock_read("answer_hash_request");
            let chunks = locked
                .get_chunks()
                .map_err(|e| HashRejection::Failed(e.into()))?;
            let have = chunks.get_have_pieces().as_slice();
            candidates
                .iter()
                .find(|file| {
                    pieces.clone().all(|piece| {
                        have.get(file.first_piece as usize + piece)
                            .is_some_and(|have| *have)
                    })
                })
                .copied()
        }
        .ok_or(HashRejection::PieceMissing)?;

        let ops = self.file_ops();
        let mut leaves: HashMap<usize, Vec<Hash>> = HashMap::new();
        for piece in pieces {
            let piece_in_file = u32::try_from(piece).map_err(too_big)?;
            leaves.insert(
                piece,
                ops.read_piece_leaves(file, piece_in_file, piece_length)
                    .map_err(HashRejection::Failed)?,
            );
        }
        let layer_tree = verifier.layers().tree(&file.root);
        let piece_height = blocks_per_piece.trailing_zeros();
        let has_layer = file.has_layer(piece_length);
        return merkle::hashes_for_slice(slice, leaf_count, |level, index| {
            if has_layer && level >= piece_height {
                return layer_tree.as_ref()?.node(level, index);
            }
            // The node covers the leaves from `first` on, all in one piece (a node below the
            // height of a piece does; a file of one piece has no node above it).
            let first = index << level;
            let piece = first / blocks_per_piece;
            let in_piece = leaves.get(&usize::try_from(piece).ok()?)?;
            let start = usize::try_from(first - piece * blocks_per_piece).ok()?;
            let end = (start + (1usize << level)).min(in_piece.len());
            if start >= in_piece.len() {
                return None;
            }
            return Some(merkle::subtree_root(&in_piece[start..end], level));
        })
        .map_err(|e| match e {
            ProofError::Unavailable { .. } => HashRejection::NoPieceLayer,
            other => HashRejection::Invalid(other.to_string()),
        });
    }
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation)]
mod tests {
    use super::*;
    use crate::piece_layers::PieceLayerStore;
    use librqbit_core::torrent_metainfo_v2::{V2File, ValidatedTorrentMetaV2Info};

    const PL: u64 = 32768;

    fn addr(n: u16) -> SocketAddr {
        return SocketAddr::from(([127, 0, 0, 1], 6000 + n));
    }

    /// A torrent of one file of `pieces` pieces: the info without layers, and the layer.
    fn one_file(pieces: usize) -> (ValidatedTorrentMetaV2Info, Vec<Hash>, Vec<V2DataFile>) {
        let len = (pieces as u64 - 1) * PL + 1000;
        let blocks = len.div_ceil(merkle::BLOCK_SIZE as u64);
        let leaves: Vec<Hash> = (0..blocks)
            .map(|i| merkle::sha256(&i.to_be_bytes()))
            .collect();
        let layer = merkle::piece_layer_from_leaves(&leaves, PL).unwrap();
        let root = merkle::root_from_file_leaves(&leaves, PL).unwrap();
        let info = ValidatedTorrentMetaV2Info {
            name: "t".to_owned(),
            raw_name: b"t".to_vec(),
            piece_length: PL as u32,
            private: false,
            files: vec![V2File {
                raw_path: vec![b"f".to_vec()],
                path: vec!["f".to_owned()],
                length: len,
                pieces_root: Some(root),
                attrs: Default::default(),
                symlink_path: None,
            }],
            piece_layers: vec![None],
            total_pieces: pieces as u64,
        };
        let files = vec![V2DataFile {
            start: 0,
            len,
            first_piece: 0,
            v2_index: 0,
            root,
        }];
        return (info, layer, files);
    }

    /// What an honest peer answers to `request`.
    fn answer(layer: &[Hash], len: u64, request: &HashRequest) -> Vec<Hash> {
        let tree = merkle::LayerTree::new(layer, PL).unwrap();
        let slice = HashSlice {
            base_layer: request.base_layer,
            index: u64::from(request.index),
            length: request.length,
            proof_layers: request.proof_layers,
        };
        return merkle::hashes_for_slice(
            &slice,
            len.div_ceil(merkle::BLOCK_SIZE as u64),
            |l, i| {
                return tree.node(l, i);
            },
        )
        .unwrap();
    }

    #[test]
    fn a_layer_is_fetched_in_runs_of_at_most_512() {
        for (pieces, runs) in [
            (2usize, 1usize),
            (3, 1),
            (17, 1),
            (512, 1),
            (513, 2),
            (600, 2),
            (1500, 3),
        ] {
            let (info, layer, files) = one_file(pieces);
            let len = info.files[0].length;
            let store = PieceLayerStore::new(&info);
            let mut fetch = LayerFetch::new(&store, &files);
            let now = Instant::now();
            let mut done = None;
            let mut asked = Vec::new();
            for run in 0..runs {
                let request = fetch.next_request(addr(1), now, |_| true).unwrap();
                asked.push(request);
                assert_eq!(request.base_layer, 1, "pieces of 2 blocks");
                assert_eq!(request.index as usize, run * request.length as usize);
                assert!(request.length <= 512 && request.length.is_power_of_two());
                assert_eq!(request.validate(), Ok(()));
                assert_eq!(request.length as usize, pieces.next_power_of_two().min(512));
                // The proof goes up to the root.
                assert_eq!(
                    request.proof_layers,
                    merkle::tree_height(len.div_ceil(16384)) - 1 - 1
                );
                let outcome = fetch
                    .on_hashes(addr(1), now, &request, &answer(&layer, len, &request))
                    .unwrap();
                if run + 1 < runs {
                    assert_eq!(outcome, HashesOutcome::Stored, "{pieces} pieces, run {run}");
                } else {
                    done = Some(outcome);
                }
            }
            assert!(fetch.next_request(addr(1), now, |_| true).is_none());
            assert!(fetch.is_done());
            let Some(HashesOutcome::Complete { root, layer: got }) = done else {
                panic!("{pieces} pieces: {done:?}");
            };
            assert_eq!(root, info.files[0].pieces_root.unwrap());
            assert_eq!(got, layer, "{pieces} pieces");
            assert_eq!(store.insert(&root, got), Ok(true));
            assert_eq!(asked.len(), runs);
        }
    }

    #[test]
    fn a_run_goes_to_one_peer_at_a_time_and_prefers_peers_that_have_its_pieces() {
        // 600 pieces: two runs, [0, 512) and [512, 600).
        let (info, _, files) = one_file(600);
        let store = PieceLayerStore::new(&info);
        let mut fetch = LayerFetch::new(&store, &files);
        let now = Instant::now();
        // A peer that has only pieces of the second run gets the second run.
        let second = fetch
            .next_request(addr(1), now, |pieces| pieces.contains(&550))
            .unwrap();
        assert_eq!(second.index, 512);
        // The first run is still free, and a peer that has nothing gets it.
        let first = fetch.next_request(addr(2), now, |_| false).unwrap();
        assert_eq!(first.index, 0);
        // Everything is handed out.
        assert!(fetch.next_request(addr(3), now, |_| true).is_none());
        assert_eq!(fetch.pending_of(addr(1)), 1);
        // A peer that goes away frees what it had.
        fetch.release_peer(addr(1));
        assert_eq!(fetch.pending_of(addr(1)), 0);
        assert_eq!(fetch.next_request(addr(3), now, |_| true).unwrap(), second);
    }

    #[test]
    fn a_rejected_run_is_retried_elsewhere_and_not_by_the_same_peer_at_once() {
        let (info, layer, files) = one_file(5);
        let len = info.files[0].length;
        let store = PieceLayerStore::new(&info);
        let mut fetch = LayerFetch::new(&store, &files);
        let now = Instant::now();
        let request = fetch.next_request(addr(1), now, |_| true).unwrap();
        fetch.on_failed(addr(1), now, &request);
        // Not the peer that rejected, for a while...
        assert!(fetch.next_request(addr(1), now, |_| true).is_none());
        assert!(
            fetch
                .next_request(
                    addr(1),
                    now + RETRY_PEER_AFTER - Duration::from_secs(1),
                    |_| true
                )
                .is_none()
        );
        // ... another peer, or the same one later.
        let again = fetch.next_request(addr(2), now, |_| true).unwrap();
        assert_eq!(again, request);
        fetch.on_failed(addr(2), now, &again);
        let later = fetch
            .next_request(addr(1), now + RETRY_PEER_AFTER, |_| true)
            .unwrap();
        assert_eq!(later, request);
        // A rejection from a peer that was not asked changes nothing.
        fetch.on_failed(addr(7), now, &request);
        assert!(
            fetch
                .on_hashes(addr(1), now, &request, &answer(&layer, len, &request))
                .is_ok()
        );
    }

    #[test]
    fn wrong_hashes_are_an_error_and_free_the_run() {
        let (info, layer, files) = one_file(5);
        let len = info.files[0].length;
        let store = PieceLayerStore::new(&info);
        let mut fetch = LayerFetch::new(&store, &files);
        let now = Instant::now();
        let request = fetch.next_request(addr(1), now, |_| true).unwrap();
        let good = answer(&layer, len, &request);
        for tamper in 0..good.len() {
            let mut bad = good.clone();
            bad[tamper][7] ^= 0x40;
            assert_eq!(
                fetch.on_hashes(addr(1), now, &request, &bad),
                Err(FetchError::BadProof(ProofError::RootMismatch)),
                "hash {tamper}"
            );
            // The run is free again, but not for the peer that lied.
            assert!(fetch.next_request(addr(1), now, |_| true).is_none());
            assert_eq!(fetch.next_request(addr(2), now, |_| true), Some(request));
            fetch.release_peer(addr(2));
            // Whatever the liar had, nothing was stored.
            assert!(!fetch.is_done());
            // Ask it again, as if after the wait, to go on.
            let again = fetch
                .next_request(addr(1), now + RETRY_PEER_AFTER, |_| true)
                .unwrap();
            assert_eq!(again, request);
        }
        // Too few hashes, too many.
        assert!(matches!(
            fetch.on_hashes(addr(1), now, &request, &good[1..]),
            Err(FetchError::BadProof(ProofError::WrongHashCount { .. }))
        ));
        let request_2 = fetch.next_request(addr(3), now, |_| true).unwrap();
        assert_eq!(request_2, request);
        let outcome = fetch.on_hashes(addr(3), now, &request_2, &good);
        assert!(
            matches!(outcome, Ok(HashesOutcome::Complete { .. })),
            "{outcome:?}"
        );
    }

    #[test]
    fn answers_nobody_is_waiting_for_are_unexpected() {
        let (info, layer, files) = one_file(5);
        let len = info.files[0].length;
        let store = PieceLayerStore::new(&info);
        let mut fetch = LayerFetch::new(&store, &files);
        let now = Instant::now();
        let request = fetch.next_request(addr(1), now, |_| true).unwrap();
        let good = answer(&layer, len, &request);
        // From the wrong peer.
        assert_eq!(
            fetch.on_hashes(addr(2), now, &request, &good),
            Ok(HashesOutcome::Unexpected)
        );
        // Another shape of the same file, another root.
        for odd in [
            HashRequest {
                index: 8,
                ..request
            },
            HashRequest {
                length: 4,
                ..request
            },
            HashRequest {
                base_layer: 0,
                ..request
            },
            HashRequest {
                proof_layers: 0,
                ..request
            },
            HashRequest {
                pieces_root: [9; 32],
                ..request
            },
        ] {
            assert_eq!(
                fetch.on_hashes(addr(1), now, &odd, &good),
                Ok(HashesOutcome::Unexpected),
                "{odd:?}"
            );
        }
        assert!(matches!(
            fetch.on_hashes(addr(1), now, &request, &good),
            Ok(HashesOutcome::Complete { .. })
        ));
        // After the layer is complete there is nothing to wait for.
        assert_eq!(
            fetch.on_hashes(addr(1), now, &request, &good),
            Ok(HashesOutcome::Unexpected)
        );
    }

    #[test]
    fn a_torrent_with_all_its_layers_has_nothing_to_fetch() {
        let (mut info, layer, files) = one_file(9);
        info.piece_layers[0] = Some(layer);
        let store = PieceLayerStore::new(&info);
        let mut fetch = LayerFetch::new(&store, &files);
        assert!(fetch.is_done());
        assert!(
            fetch
                .next_request(addr(1), Instant::now(), |_| true)
                .is_none()
        );
    }

    fn request(index: u32) -> HashRequest {
        return HashRequest {
            pieces_root: [index as u8; 32],
            base_layer: 1,
            index,
            length: 2,
            proof_layers: 3,
        };
    }

    #[test]
    fn requests_sent_are_answered_once_and_late_answers_are_recognised() {
        let mut pending = PendingHashRequests::default();
        let start = Instant::now();
        assert!(pending.is_empty());
        pending.insert(request(0), start);
        pending.insert(request(2), start + Duration::from_secs(20));
        assert_eq!(pending.len(), 2);
        assert_eq!(pending.take(&request(4)), SentRequest::Unknown);
        assert_eq!(pending.take(&request(0)), SentRequest::Outstanding);
        // Only once.
        assert_eq!(pending.take(&request(0)), SentRequest::Unknown);

        pending.insert(request(0), start);
        // Nothing has been out for too long yet.
        let timeout = Duration::from_secs(30);
        assert!(
            pending
                .expire(start + Duration::from_secs(29), timeout)
                .is_empty()
        );
        let expired = pending.expire(start + Duration::from_secs(30), timeout);
        assert_eq!(expired, vec![request(0)]);
        assert_eq!(pending.len(), 1);
        // The answer that comes after all is not an unsolicited one, and counts once.
        assert_eq!(pending.take(&request(0)), SentRequest::Expired);
        assert_eq!(pending.take(&request(0)), SentRequest::Unknown);
        assert_eq!(pending.take(&request(2)), SentRequest::Outstanding);
    }

    #[test]
    fn only_so_many_expired_requests_are_remembered() {
        let mut pending = PendingHashRequests::default();
        let start = Instant::now();
        let total = PendingHashRequests::REMEMBER_EXPIRED as u32 + 5;
        for index in 0..total {
            pending.insert(request(index * 2), start);
        }
        assert_eq!(
            pending
                .expire(start + Duration::from_secs(60), Duration::from_secs(30))
                .len(),
            total as usize
        );
        let remembered = (0..total)
            .filter(|index| pending.take(&request(index * 2)) == SentRequest::Expired)
            .count();
        assert_eq!(remembered, PendingHashRequests::REMEMBER_EXPIRED);
    }
}

/// How a hash answer relates to the requests we sent to a peer.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum SentRequest {
    /// We are waiting for it.
    Outstanding,
    /// We gave up on it (it timed out), but the answer may still come.
    Expired,
    /// We never sent it.
    Unknown,
}

/// The hash requests sent to one peer that it has not answered yet.
#[derive(Debug, Default)]
pub(super) struct PendingHashRequests {
    sent: HashMap<HashRequest, Instant>,
    /// The ones that timed out, so that a late answer is not taken for an unsolicited one.
    expired: VecDeque<HashRequest>,
}

impl PendingHashRequests {
    const REMEMBER_EXPIRED: usize = 64;

    pub(super) fn is_empty(&self) -> bool {
        return self.sent.is_empty();
    }

    pub(super) fn len(&self) -> usize {
        return self.sent.len();
    }

    pub(super) fn insert(&mut self, request: HashRequest, now: Instant) {
        self.sent.insert(request, now);
    }

    /// An answer (or a rejection) of `request` came in.
    pub(super) fn take(&mut self, request: &HashRequest) -> SentRequest {
        if self.sent.remove(request).is_some() {
            return SentRequest::Outstanding;
        }
        if let Some(position) = self.expired.iter().position(|expired| expired == request) {
            self.expired.remove(position);
            return SentRequest::Expired;
        }
        return SentRequest::Unknown;
    }

    /// Forget the requests that are older than `timeout`, and give them back.
    pub(super) fn expire(&mut self, now: Instant, timeout: Duration) -> Vec<HashRequest> {
        let timed_out: Vec<HashRequest> = self
            .sent
            .iter()
            .filter(|(_, at)| now.duration_since(**at) >= timeout)
            .map(|(request, _)| *request)
            .collect();
        for request in &timed_out {
            self.sent.remove(request);
            if self.expired.len() == Self::REMEMBER_EXPIRED {
                self.expired.pop_front();
            }
            self.expired.push_back(*request);
        }
        return timed_out;
    }
}

/// Counts a hash request being served, until it is dropped.
struct ServingGuard(Arc<AtomicUsize>);

impl Drop for ServingGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl TorrentStateLive {
    /// Whether there are piece layers to fetch.
    pub(super) fn layers_wanted(&self) -> bool {
        return self
            .metadata()
            .verifier
            .layers()
            .is_some_and(|layers| !layers.is_complete());
    }

    /// A v2-only torrent can't check a piece of a file whose layer it doesn't have yet, so it
    /// doesn't download it. (A hybrid torrent goes by v1 meanwhile.)
    pub(super) fn piece_awaits_layer(&self, piece: ValidPieceIndex) -> bool {
        let PieceVerifier::V2(v2) = &self.metadata().verifier else {
            return false;
        };
        if v2.layers().is_complete() {
            return false;
        }
        return v2.file_of_piece(piece.get()).is_some_and(|file| {
            return file.has_layer(v2.piece_length()) && !v2.layers().is_known(&file.root);
        });
    }

    /// A whole piece layer arrived, every run of it checked against the `pieces root`. Store it
    /// (it is checked once more), and see what it unlocks.
    pub(super) fn on_layer_fetched(
        self: &Arc<Self>,
        root: Hash,
        layer: Vec<Hash>,
    ) -> anyhow::Result<()> {
        let verifier = &self.metadata().verifier;
        let layers = verifier.layers().context("the torrent has no v2 part")?;
        if !layers
            .insert(&root, layer)
            .context("the fetched piece layer is wrong")?
        {
            return Ok(());
        }
        info!(
            id = self.shared.id,
            info_hash = ?self.shared.info_hash,
            missing = layers.missing(),
            "fetched a piece layer"
        );
        // The pieces of that file can be downloaded now (v2-only), and others may be asked for
        // more runs.
        self.new_pieces_notify.notify_waiters();
        self.layer_notify.notify_waiters();
        if matches!(verifier, PieceVerifier::Hybrid(..)) {
            self.spawn_hybrid_reverification(root);
        }
        if layers.is_complete() && !self.layers_finalized.swap(true, Ordering::AcqRel) {
            self.spawn_layers_finalization();
        }
        return Ok(());
    }

    /// A hybrid torrent had checked the pieces of the file over v1 only, while its layer was
    /// unknown. Check them against v2 as well: if the two disagree the torrent contradicts
    /// itself, and it stops with an error.
    fn spawn_hybrid_reverification(self: &Arc<Self>, root: Hash) {
        let state = self.clone();
        self.spawn(
            tracing::debug_span!(parent: self.shared.span.clone(), "hybrid_reverification"),
            format!("[{}]hybrid_reverification", self.shared.id),
            async move {
                let Some(v2) = state.metadata().verifier.v2() else {
                    return Ok(());
                };
                let pieces: Vec<u32> = v2
                    .files()
                    .iter()
                    .filter(|file| file.root == root)
                    .flat_map(|file| {
                        let count = file.piece_count(v2.piece_length());
                        return file.first_piece..file.first_piece + count;
                    })
                    .collect();
                let mut checked = 0u32;
                for piece in pieces {
                    let have = state
                        .lock_read("hybrid_reverification")
                        .get_chunks()?
                        .get_have_pieces()
                        .as_slice()
                        .get(piece as usize)
                        .is_some_and(|have| *have);
                    let Some(index) = state.lengths.validate_piece_index(piece) else {
                        continue;
                    };
                    if !have {
                        continue;
                    }
                    let result = state
                        .shared
                        .spawner
                        .block_in_place_with_semaphore(|| state.file_ops().check_piece(index))
                        .await;
                    match result {
                        Ok(true) => checked += 1,
                        Ok(false) => warn!(
                            id = state.shared.id,
                            piece, "a piece we have fails both v1 and v2 after fetching the layer"
                        ),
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
                            let _ = state.on_fatal_error(e);
                            return Ok(());
                        }
                        Err(e) => warn!(
                            id = state.shared.id,
                            piece, "could not check a piece against v2: {e:#}"
                        ),
                    }
                }
                debug!(id = state.shared.id, checked, "checked pieces against v2");
                return Ok(());
            },
        );
    }

    /// All piece layers are known: the torrent's `.torrent` bytes get them, so that they are
    /// persisted and a restart does not fetch them again.
    fn spawn_layers_finalization(self: &Arc<Self>) {
        let state = self.clone();
        let Some(session) = self.shared.session.upgrade() else {
            return;
        };
        // Not a torrent task: stopping or pausing the torrent must not cut the saving short.
        // `Session::stop` waits for it.
        let task_session = session.clone();
        session.spawn_must_finish(
            tracing::debug_span!(parent: self.shared.span.clone(), "layers_finalization"),
            format!("[{}]layers_finalization", self.shared.id),
            async move {
                let session = task_session;
                let Some(handle) = session.get(TorrentIdOrHash::Id(state.shared.id)) else {
                    return Ok(());
                };
                let Some(current) = handle.metadata.load_full() else {
                    return Ok(());
                };
                let rebuilt = state
                    .shared
                    .spawner
                    .block_in_place_with_semaphore(|| current.with_known_layers())
                    .await;
                match rebuilt {
                    Ok(metadata) => {
                        handle.metadata.store(Some(Arc::new(metadata)));
                        info!(
                            id = state.shared.id,
                            info_hash = ?state.shared.info_hash,
                            "all piece layers known, saving them with the torrent"
                        );
                        session.persist_updated_torrent_bytes(&handle).await;
                    }
                    Err(e) => warn!(
                        id = state.shared.id,
                        "could not put the piece layers in the torrent file: {e:#}"
                    ),
                }
                return Ok(());
            },
        );
    }
}

impl PeerHandler {
    /// Whether hash messages may go to this peer: only on a v2 connection (the handshake
    /// settled on the truncated v2 hash, directly or by an upgrade), as libtorrent drops a
    /// peer that sends a hash message on a v1 connection. In a v2-only torrent every
    /// connection is a v2 one. In a hybrid, the peer's v2 bit alone does not make it one: the
    /// connection has to have been upgraded, or dialled with the v2 hash.
    pub(super) fn hash_messages_allowed(&self) -> bool {
        return match &self.state.metadata().verifier {
            PieceVerifier::V1(_) => false,
            PieceVerifier::V2(_) => true,
            PieceVerifier::Hybrid(..) => self.lock_flow_control("hash messages").protocol_v2,
        };
    }

    /// Whether the connection should stay open for the piece layers, even if it is of no
    /// other use.
    pub(super) fn wants_hashes_from_peer(&self) -> bool {
        return self.state.layers_wanted() && self.hash_messages_allowed();
    }

    /// The job of asking this peer for the piece layers the torrent lacks. It never ends on its
    /// own (the connection lives or dies by other tasks).
    pub(super) async fn task_peer_hash_requester(&self) -> crate::Result<()> {
        if !self.state.layers_wanted() {
            std::future::pending::<()>().await;
        }
        // Runs of pieces that the peer has are asked of it first, so its bitfield is waited for.
        // A peer with no pieces may never send one (BEP 3 allows leaving it out), and it can
        // still answer from the piece layers of its `.torrent`: it is asked after a while.
        let _ = tokio::time::timeout(BITFIELD_WAIT, self.wait_for_bitfield()).await;
        loop {
            if !self.state.layers_wanted() {
                std::future::pending::<()>().await;
            }
            let notified = self.state.layer_notify.notified();
            self.expire_hash_requests();
            if self.hash_messages_allowed() && self.send_hash_requests().is_err() {
                // The connection is closing.
                std::future::pending::<()>().await;
            }
            // Timeouts are noticed by polling, the rest by notification.
            let _ = tokio::time::timeout(Duration::from_secs(1), notified).await;
        }
    }

    /// Give runs that this peer sat on for too long to others.
    fn expire_hash_requests(&self) {
        let now = Instant::now();
        let expired = self.hash_requests.lock().expire(now, HASH_REQUEST_TIMEOUT);
        if expired.is_empty() {
            return;
        }
        let mut fetch = self.state.layer_fetch.lock();
        for request in &expired {
            debug!(addr = %self.addr, ?request, "the peer did not answer a hash request in time");
            fetch.on_failed(self.addr, now, request);
        }
        drop(fetch);
        self.state.layer_notify.notify_waiters();
    }

    /// Send hash requests until the peer has the most it may have outstanding.
    fn send_hash_requests(&self) -> Result<(), ()> {
        loop {
            if self.hash_requests.lock().len() >= MAX_OUTSTANDING_HASH_REQUESTS_PER_PEER {
                return Ok(());
            }
            let Some(bitfield) = self
                .state
                .peers
                .with_live(self.addr, |live| live.bitfield.clone())
            else {
                return Err(());
            };
            let now = Instant::now();
            let request = self
                .state
                .layer_fetch
                .lock()
                .next_request(self.addr, now, |pieces| {
                    let end = (pieces.end as usize).min(bitfield.len());
                    return bitfield
                        .get(pieces.start as usize..end)
                        .is_some_and(|have| have.any());
                });
            let Some(request) = request else {
                return Ok(());
            };
            self.hash_requests.lock().insert(request, now);
            trace!(addr = %self.addr, ?request, "asking for hashes");
            if self
                .tx
                .send(WriterRequest::Message(Message::HashRequest(request)))
                .is_err()
            {
                return Err(());
            }
        }
    }

    /// The peer answered one of our hash requests.
    pub(super) fn on_hashes(&self, hashes: Hashes<ByteBuf<'_>>) -> anyhow::Result<()> {
        let request = hashes.request;
        match self.hash_requests.lock().take(&request) {
            SentRequest::Outstanding => {}
            // It took too long and the run was given to somebody else.
            SentRequest::Expired => return Ok(()),
            SentRequest::Unknown => {
                anyhow::bail!("received hashes that answer no hash request of ours: {request:?}")
            }
        }
        let list = hashes.hashes();
        let outcome =
            self.state
                .layer_fetch
                .lock()
                .on_hashes(self.addr, Instant::now(), &request, &list);
        self.state.layer_notify.notify_waiters();
        match outcome {
            Ok(HashesOutcome::Stored) => {}
            Ok(HashesOutcome::Unexpected) => {
                debug!(addr = %self.addr, ?request, "hashes that nobody waits for any more");
            }
            Ok(HashesOutcome::Complete { root, layer }) => {
                self.state.on_layer_fetched(root, layer)?;
            }
            // Like a piece that fails its check: the peer sends garbage, drop it.
            Err(error) => anyhow::bail!("the peer sent bad hashes: {error}"),
        }
        return Ok(());
    }

    /// The peer will not answer one of our hash requests.
    pub(super) fn on_hash_reject(&self, request: HashRequest) {
        match self.hash_requests.lock().take(&request) {
            SentRequest::Outstanding => {
                self.state
                    .layer_fetch
                    .lock()
                    .on_failed(self.addr, Instant::now(), &request);
                self.state.layer_notify.notify_waiters();
            }
            // A rejection of something we did not ask for is harmless (libtorrent ignores it
            // as well), unlike hashes, which would be data we did not ask for.
            SentRequest::Expired | SentRequest::Unknown => {
                debug!(addr = %self.addr, ?request, "ignoring a hash reject for no pending request");
            }
        }
    }

    /// The peer asks for hashes of our files.
    pub(super) fn on_hash_request(&self, request: HashRequest) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.state.metadata().verifier.v2().is_some(),
            "hash request for a torrent that has no v2 part"
        );
        let reject = |reason: &dyn std::fmt::Display| -> anyhow::Result<()> {
            debug!(addr = %self.addr, ?request, "rejecting a hash request: {reason}");
            self.tx
                .send(WriterRequest::Message(Message::HashReject(request)))?;
            return Ok(());
        };
        if self.state.torrent().options.disable_upload() {
            return reject(&"uploading is disabled");
        }
        if let Err(error) = request.validate() {
            return reject(&error);
        }
        // Hash requests are served to choked peers too, but fewer at a time.
        let choked = self
            .state
            .peers
            .with_live(self.addr, |live| live.choke.is_choked())
            .unwrap_or(true);
        let limit = if choked {
            MAX_SERVED_HASH_REQUESTS_CHOKED
        } else {
            MAX_SERVED_HASH_REQUESTS_UNCHOKED
        };
        if self.served_hash_requests.fetch_add(1, Ordering::AcqRel) >= limit {
            self.served_hash_requests.fetch_sub(1, Ordering::AcqRel);
            return reject(&"too many hash requests at once");
        }
        let guard = ServingGuard(self.served_hash_requests.clone());
        let state = self.state.clone();
        let tx = self.tx.clone();
        let token = self.cancel_token.clone();
        let addr = self.addr;
        self.state.spawn(
            tracing::debug_span!(parent: self.state.shared.span.clone(), "hash_request", %addr),
            format!("[{}][addr={addr}]hash_request", self.state.shared.id),
            async move {
                let _guard = guard;
                if !choked {
                    // Counts against the upload rate limits like the pieces do.
                    let bytes = u32::try_from(request.hash_count() * 32)
                        .ok()
                        .and_then(NonZeroU32::new);
                    if let Some(bytes) = bytes {
                        let limited = prepare_hash_upload(&state, bytes);
                        tokio::select! {
                            biased;
                            _ = token.cancelled() => return Ok(()),
                            _ = tx.closed() => return Ok(()),
                            result = limited => result?,
                        }
                    }
                }
                let answer = state
                    .shared
                    .spawner
                    .block_in_place_with_semaphore(|| state.answer_hash_request(&request))
                    .await;
                let message = match answer {
                    Ok(hashes) => match Hashes::new(request, &hashes) {
                        Ok(hashes) => WriterRequest::Hashes(hashes),
                        Err(error) => {
                            warn!(%addr, "bug: made a wrong hashes message: {error}");
                            WriterRequest::Message(Message::HashReject(request))
                        }
                    },
                    Err(rejection) => {
                        debug!(%addr, ?request, "rejecting a hash request: {rejection}");
                        WriterRequest::Message(Message::HashReject(request))
                    }
                };
                let _ = tx.send(message);
                return Ok(());
            },
        );
        return Ok(());
    }
}

/// Wait until the torrent's and the session's upload rate limits allow `bytes` more.
async fn prepare_hash_upload(state: &TorrentStateLive, bytes: NonZeroU32) -> crate::Result<()> {
    state.ratelimits.prepare_for_upload(bytes).await?;
    if let Some(session) = state.shared.session.upgrade() {
        session.ratelimits.prepare_for_upload(bytes).await?;
    }
    return Ok(());
}
