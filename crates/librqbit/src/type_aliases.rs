use std::net::SocketAddr;

use futures::stream::BoxStream;
use librqbit_core::hash_id::Id20;
use tokio::io::AsyncWrite;

use crate::{file_info::FileInfo, storage::TorrentStorage, vectored_traits::AsyncReadVectored};

// NOTE: Msb0 is used because that's what bittorrent protocol uses for bitfield.
// Don't change to Lsb0 even though it might be a bit faster (in theory) on LE architectures.
pub type BS = bitvec::slice::BitSlice<u8, bitvec::order::Msb0>;
pub type BF = bitvec::boxed::BitBox<u8, bitvec::order::Msb0>;

pub type PeerHandle = SocketAddr;
/// A peer that a peer source (tracker, DHT, LSD, ...) found, and the swarm it found it in.
///
/// A torrent has one swarm per protocol id (BEP 52): a hybrid has the v1 hash's and the
/// truncated v2 hash's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwarmPeer {
    pub addr: SocketAddr,
    /// The protocol id the peer was found under.
    pub swarm: Id20,
}

pub type PeerStream = BoxStream<'static, SwarmPeer>;
pub type FileInfos = Vec<FileInfo>;
pub(crate) type FileStorage = Box<dyn TorrentStorage>;
pub(crate) type FilePriorities = Vec<usize>;

pub(crate) type BoxAsyncReadVectored = Box<dyn AsyncReadVectored + Unpin + Send + 'static>;
pub(crate) type BoxAsyncWrite = Box<dyn AsyncWrite + Unpin + Send + 'static>;
