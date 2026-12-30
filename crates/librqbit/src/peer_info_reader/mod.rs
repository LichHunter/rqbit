use std::{net::SocketAddr, sync::Arc};

use anyhow::Context;
use buffers::{ByteBuf, ByteBufOwned};
use bytes::Bytes;
use librqbit_core::{
    constants::CHUNK_SIZE,
    hash_id::Id20,
    info_hash::InfoHashes,
    lengths::{UploadRange, last_element_size},
};
use parking_lot::{Mutex, RwLock};
use peer_binary_protocol::{
    Handshake, Message,
    extended::{
        ExtendedMessage, PeerExtendedMessageIds,
        handshake::ExtendedHandshake,
        ut_metadata::{UtMetadata, UtMetadataData},
    },
};
use tokio::sync::mpsc::UnboundedSender;
use tracing::{trace, warn};

use crate::{
    peer_connection::{
        PeerConnection, PeerConnectionHandler, PeerConnectionOptions, WriterRequest,
    },
    spawn_utils::BlockingSpawner,
    stream_connect::{ConnectionKind, StreamConnector},
};

/// Fetch the info dict of the torrent `expected` (a magnet's identity) from one peer (BEP 9).
///
/// The peer is dialed with `dial_id`: the id of the swarm it was found in (one of the magnet's
/// protocol ids). The assembled bytes must verify against every
/// hash the magnet has, see [`InfoHashes::verify_info_bytes`]; on a mismatch this peer's
/// metadata is an error (and the caller tries other peers).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn read_metainfo_from_peer(
    addr: SocketAddr,
    dial_id: Id20,
    peer_id: Id20,
    expected: InfoHashes,
    peer_connection_options: Option<PeerConnectionOptions>,
    spawner: BlockingSpawner,
    connector: Arc<StreamConnector>,
    client_name_and_version: String,
) -> anyhow::Result<FetchedInfo> {
    let info_hash = dial_id;
    let (result_tx, result_rx) = tokio::sync::oneshot::channel::<FetchedInfo>();
    let (writer_tx, writer_rx) = tokio::sync::mpsc::unbounded_channel::<WriterRequest>();
    let handler = Handler {
        addr,
        expected,
        writer_tx,
        result_tx: Mutex::new(Some(result_tx)),
        locked: RwLock::new(HandlerState::default()),
        client_name_and_version,
    };
    let connection = PeerConnection::new(
        addr,
        info_hash,
        peer_id,
        handler,
        peer_connection_options,
        spawner,
        connector,
    );

    let result_reader = result_rx;
    let (_, brx) = tokio::sync::broadcast::channel(1);
    let connection_runner = async move { connection.manage_peer_outgoing(writer_rx, brx).await };

    tokio::select! {
        result = result_reader => Ok(result?),
        whatever = connection_runner => match whatever {
            Ok(_) => anyhow::bail!("connection runner completed first"),
            Err(e) => Err(e.into())
        }
    }
}

#[derive(Default)]
struct HandlerLocked {
    metadata_size: u32,
    total_pieces: usize,
    buffer: Vec<u8>,
    received_pieces: Vec<bool>,
}

impl HandlerLocked {
    fn new(metadata_size: u32) -> anyhow::Result<Self> {
        if metadata_size > 32 * 1024 * 1024 {
            anyhow::bail!("metadata size {} is too big", metadata_size);
        }
        let buffer = vec![0u8; metadata_size as usize];
        let total_pieces: usize = (metadata_size as u64)
            .div_ceil(CHUNK_SIZE as u64)
            .try_into()?;
        let received_pieces = vec![false; total_pieces];
        Ok(Self {
            metadata_size,
            received_pieces,
            buffer,
            total_pieces,
        })
    }
    fn piece_size(&self, index: u32) -> usize {
        if index as usize == self.total_pieces - 1 {
            last_element_size(self.metadata_size as u64, CHUNK_SIZE as u64)
                .try_into()
                .unwrap()
        } else {
            CHUNK_SIZE as usize
        }
    }
    /// Record a piece. When it was the last one, the assembled bytes are verified against
    /// `expected` and the identity they have is returned.
    fn record_piece(
        &mut self,
        d: &UtMetadataData<ByteBuf>,
        expected: &InfoHashes,
    ) -> anyhow::Result<Option<InfoHashes>> {
        let piece = d.piece();
        if piece as usize >= self.total_pieces {
            anyhow::bail!("wrong index");
        }
        let offset = (piece * CHUNK_SIZE) as usize;
        let size = self.piece_size(piece);
        if d.len() != size {
            anyhow::bail!(
                "expected length of piece {} to be {}, but got {}",
                piece,
                size,
                d.len()
            );
        }
        if self.received_pieces[piece as usize] {
            anyhow::bail!("already received piece {}", piece);
        }
        d.copy_to_slice(&mut self.buffer[offset..offset + d.len()]);
        self.received_pieces[piece as usize] = true;

        if self.received_pieces.iter().all(|p| *p) {
            // The bytes are what the magnet link commits to, or they are worthless.
            let info_hashes = expected
                .verify_info_bytes(&self.buffer)
                .context("info checksum invalid")?;
            if expected.btmh_ignored_by(&info_hashes) {
                warn!(
                    "magnet link has a btmh, but the metadata doesn't declare `meta version` 2, ignoring the btmh"
                );
            }
            Ok(Some(info_hashes))
        } else {
            Ok(None)
        }
    }
}

/// Metadata fetched from a peer and verified against the magnet link.
pub(crate) struct FetchedInfo {
    /// The exact bytes of the info dict.
    pub info_bytes: ByteBufOwned,
    /// The identity the info dict has (it may know more than the magnet did).
    pub info_hashes: InfoHashes,
}

#[derive(Default)]
struct HandlerState {
    extension_ids: PeerExtendedMessageIds,
    metadata_size: Option<u32>,
    metadata: Option<HandlerLocked>,
}

struct Handler {
    addr: SocketAddr,
    expected: InfoHashes,
    writer_tx: UnboundedSender<WriterRequest>,
    result_tx: Mutex<Option<tokio::sync::oneshot::Sender<FetchedInfo>>>,
    locked: RwLock<HandlerState>,
    client_name_and_version: String,
}

impl PeerConnectionHandler for Handler {
    #[allow(clippy::needless_return)]
    fn update_my_extended_handshake(
        &self,
        handshake: &mut ExtendedHandshake<ByteBuf>,
    ) -> anyhow::Result<()> {
        handshake.m.lt_donthave = None;
        return Ok(());
    }

    #[allow(clippy::needless_return)]
    fn expecting_data(&self) -> bool {
        // This connection exists only to fetch metadata: from the handshake until the last
        // piece arrives, the peer is always expected to be sending us something.
        return true;
    }

    fn should_send_bitfield(&self) -> bool {
        false
    }

    fn serialize_bitfield_message_to_buf(&self, _buf: &mut [u8]) -> anyhow::Result<usize> {
        Ok(0)
    }

    fn on_handshake(&self, handshake: Handshake, _kind: ConnectionKind) -> anyhow::Result<()> {
        if !handshake.supports_extended() {
            anyhow::bail!(
                "this peer does not support extended handshaking, which is a prerequisite to download metadata"
            )
        }
        Ok(())
    }

    async fn on_received_message(&self, msg: Message<'_>) -> anyhow::Result<()> {
        trace!("{}: received message: {:?}", self.addr, msg);

        if let Message::Extended(ExtendedMessage::UtMetadata(UtMetadata::Data(utdata))) = msg {
            let completed_metadata = {
                let mut state = self.locked.write();
                let metadata = state.metadata.as_mut().ok_or_else(|| {
                    anyhow::anyhow!("received metadata before metadata negotiation")
                })?;
                match metadata.record_piece(&utdata, &self.expected)? {
                    Some(info_hashes) => state
                        .metadata
                        .take()
                        .map(|metadata| (Bytes::from(metadata.buffer), info_hashes)),
                    None => None,
                }
            };
            if let Some((buf, info_hashes)) = completed_metadata {
                self.result_tx
                    .lock()
                    .take()
                    .ok_or_else(|| anyhow::anyhow!("oneshot is consumed"))?
                    .send(FetchedInfo {
                        info_bytes: ByteBufOwned(buf),
                        info_hashes,
                    })
                    .map_err(|_| anyhow::anyhow!("metadata fetched, but consumer closed"))?;
            }
        }
        Ok(())
    }

    fn on_uploaded_bytes(&self, _bytes: u32) {}

    fn read_chunk(&self, _chunk: &UploadRange, _buf: &mut [u8]) -> anyhow::Result<()> {
        anyhow::bail!("the peer is not supposed to be requesting chunks")
    }

    fn on_extended_handshake(
        &self,
        extended_handshake: &ExtendedHandshake<ByteBuf>,
    ) -> anyhow::Result<()> {
        let mut state = self.locked.write();
        state.extension_ids = extended_handshake.m;
        // A zero size can never describe a valid info dictionary; treat it as absent.
        if let Some(metadata_size) = extended_handshake.metadata_size.filter(|size| *size > 0) {
            if state
                .metadata
                .as_ref()
                .is_some_and(|metadata| metadata.metadata_size != metadata_size)
            {
                anyhow::bail!("peer changed metadata_size during metadata transfer");
            }
            state.metadata_size = Some(metadata_size);
        }
        if state.extension_ids.ut_metadata.is_none() || state.metadata.is_some() {
            return Ok(());
        }
        let Some(metadata_size) = state.metadata_size else {
            return Ok(());
        };
        let metadata = HandlerLocked::new(metadata_size)?;
        let total_pieces = metadata.total_pieces;
        state.metadata = Some(metadata);
        drop(state);

        self.writer_tx
            .send(WriterRequest::Message(Message::Unchoke))?;
        self.writer_tx
            .send(WriterRequest::Message(Message::Interested))?;

        for piece in 0..total_pieces {
            self.writer_tx
                .send(WriterRequest::Message(Message::Extended(
                    ExtendedMessage::UtMetadata(UtMetadata::Request(piece.try_into()?)),
                )))?;
        }
        Ok(())
    }

    fn should_transmit_have(&self, _id: librqbit_core::lengths::ValidPieceIndex) -> bool {
        false
    }

    fn client_name_and_version(&self) -> &str {
        &self.client_name_and_version
    }
}
