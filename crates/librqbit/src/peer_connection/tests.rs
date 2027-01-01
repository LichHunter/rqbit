mod bep52_handshake;
mod dht_negotiation;
mod extension_runtime;
mod idle_timeout;
mod mse_outgoing;

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use buffers::{ByteBuf, ByteBufOwned};
use clone_to_owned::CloneToOwned;
use librqbit_core::{
    hash_id::Id20,
    info_hash::InfoHashes,
    lengths::{UploadRange, ValidPieceIndex},
};
use parking_lot::RwLock;
use peer_binary_protocol::{
    Handshake, MAX_MSG_LEN, Message,
    extended::{
        PeerExtendedMessageIds, handshake::ExtendedHandshake, ut_metadata::UtMetadata,
        ut_pex::UtPex,
    },
};
use tokio::time::timeout;

use super::{
    PeerConnection, PeerConnectionHandler, PeerConnectionOptions, WriterRequest,
    reader::map_handshake_buffer, writer::writer_extension_enabled,
};

/// What a test that scripts the peer's side of the BitTorrent handshake byte by byte sets as
/// `PeerConnectionOptions::encryption`: no message stream encryption, whose key exchange such a
/// peer would see in front of the handshake it reads. The tests that do speak MSE are in
/// `mse_outgoing`.
fn no_encryption() -> Option<mse::EncryptionOptions> {
    return Some(mse::EncryptionOptions {
        policy: mse::EncryptionPolicy::Disabled,
        ..Default::default()
    });
}
use crate::{
    Error, Result,
    read_buf::ReadBuf,
    session::CheckedIncomingConnection,
    spawn_utils::BlockingSpawner,
    stream_connect::{ConnectionKind, StreamConnector, StreamConnectorArgs},
    type_aliases::BoxAsyncReadVectored,
    vectored_traits::AsyncReadVectoredIntoCompat,
};
