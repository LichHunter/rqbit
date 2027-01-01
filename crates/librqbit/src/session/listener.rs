use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use anyhow::Context;
use futures::{StreamExt, TryFutureExt, stream::FuturesUnordered};
use librqbit_core::hash_id::Id20;
use librqbit_dualstack_sockets::TcpListener;
use librqbit_utp::{BindDevice, UtpSocketUdp};
use mse::{EncryptionOptions, EncryptionPolicy, stream::MseReader};
use peer_binary_protocol::Handshake;
use tokio::io::AsyncReadExt;
use tracing::{Instrument, debug, debug_span, info, trace, warn};

use super::{Session, TorrentId};
use crate::{
    ManagedTorrent,
    listen::{Accept, ListenResult},
    peer_encryption::{self, PeerEncryption},
    read_buf::ReadBuf,
    stream_connect::ConnectionKind,
    torrent_state::TorrentStateLive,
    type_aliases::{BoxAsyncReadVectored, BoxAsyncWrite},
    vectored_traits::AsyncReadVectoredIntoCompat,
};

pub(crate) struct CheckedIncomingConnection {
    pub kind: ConnectionKind,
    pub addr: SocketAddr,
    pub reader: BoxAsyncReadVectored,
    pub writer: BoxAsyncWrite,
    pub read_buf: ReadBuf,
    pub handshake: Handshake,
    /// How the connection is protected: what the peer's MSE handshake chose, or `None` for a
    /// plain connection.
    pub encryption: PeerEncryption,
}

/// Why an incoming connection was not accepted.
#[derive(thiserror::Error, Debug)]
pub(crate) enum IncomingError {
    #[error("incoming ip {0} is in blocklist")]
    Blocklisted(IpAddr),
    #[error("incoming ip {0} is not in allowlist")]
    NotAllowlisted(IpAddr),
    #[error("error reading the start of the connection: {0}")]
    ReadStart(#[source] std::io::Error),
    #[error("peer disconnected before saying what it is")]
    DisconnectedAtStart,
    #[error("timeout reading the start of the connection")]
    StartTimeout,
    #[error("the peer started an MSE handshake, and encryption is disabled")]
    MseNotAllowed,
    #[error("the peer started a plain connection, and encryption is required")]
    PlainNotAllowed,
    #[error("MSE handshake failed: {0}")]
    Mse(#[source] mse::MseError),
    #[error("error reading handshake: {0}")]
    ReadHandshake(#[source] crate::Error),
    #[error("seems like we are connecting to ourselves, ignoring")]
    ConnectingToOurselves,
    #[error("didn't find a matching torrent {0:?}")]
    UnknownTorrent(Id20),
    #[error(
        "the handshake names {handshake:?}, which is not the torrent {torrent} that the MSE handshake asked for"
    )]
    HandshakeIsNotTheMseTorrent { handshake: Id20, torrent: TorrentId },
    #[error("torrent {0} is not live, ignoring connection")]
    TorrentNotLive(TorrentId),
}

/// A connection whose start has been looked at: it is plain, or the MSE handshake is done.
struct Started {
    reader: BoxAsyncReadVectored,
    writer: BoxAsyncWrite,
    encryption: PeerEncryption,
    /// The torrent the MSE handshake asked for (not for a plain connection).
    mse_torrent: Option<(TorrentId, Arc<ManagedTorrent>)>,
}

#[cfg(test)]
mod mse_tests;

/// The length of what a plain connection starts with and that cannot be anything else: the
/// handshake's length byte and protocol string.
const PLAIN_START_LEN: usize = 20;

/// Read the start of a connection until it is known whether it is a BitTorrent handshake (the
/// `bool` says it is not: the connection is MSE). The bytes read are returned, to be given back.
/// Bounded by `timeout`: a peer that sends nothing, or only the start of a handshake, is dropped.
async fn read_start(
    reader: &mut BoxAsyncReadVectored,
    timeout: Duration,
) -> Result<(bool, Vec<u8>), IncomingError> {
    let mut start = [0u8; PLAIN_START_LEN];
    let mut len = 0;
    let read = async {
        loop {
            let n = reader
                .read(&mut start[len..])
                .await
                .map_err(IncomingError::ReadStart)?;
            if n == 0 {
                return Err(IncomingError::DisconnectedAtStart);
            }
            len += n;
            if Handshake::check_prefix(&start[..len]).is_err() {
                return Ok(true);
            }
            if len == PLAIN_START_LEN {
                return Ok(false);
            }
        }
    };
    let is_mse = tokio::time::timeout(timeout, read)
        .await
        .map_err(|_| IncomingError::StartTimeout)??;
    Ok((is_mse, start[..len].to_vec()))
}

impl Session {
    pub(super) fn spawn_listeners(
        self: &Arc<Self>,
        mut listen: ListenResult,
        bind_device: Option<&BindDevice>,
    ) {
        let max_pending = listen.max_pending_incoming_handshake_checks;
        if let Some(tcp) = listen.tcp_socket.take() {
            self.spawn_tcp_listener(tcp, listen.addr, max_pending);
        }
        let forward_udp = listen.utp_socket.is_some();
        if let Some(utp) = listen.utp_socket.take() {
            self.spawn_utp_listener(utp, listen.addr, max_pending);
        }
        if listen.enable_upnp_port_forwarding
            && let Some(announce_port) = listen.announce_port
        {
            info!(
                port = announce_port,
                forward_udp, "starting UPnP port forwarder"
            );
            self.spawn(
                debug_span!(parent: self.rs(), "upnp_forward", port = announce_port),
                "upnp_forward",
                Self::task_upnp_port_forwarder(announce_port, bind_device.cloned(), forward_udp),
            );
        }
    }

    fn spawn_tcp_listener(
        self: &Arc<Self>,
        tcp: TcpListener,
        addr: SocketAddr,
        max_pending: usize,
    ) {
        let this = self.clone();
        self.spawn(
            debug_span!(parent: self.rs(), "tcp_listen", addr = ?addr),
            "tcp_listen",
            async move { this.task_listener(tcp, max_pending).await },
        );
    }

    fn spawn_utp_listener(
        self: &Arc<Self>,
        utp: Arc<UtpSocketUdp>,
        addr: SocketAddr,
        max_pending: usize,
    ) {
        let this = self.clone();
        self.spawn(
            debug_span!(parent: self.rs(), "utp_listen", addr = ?addr),
            "utp_listen",
            async move { this.task_listener(utp, max_pending).await },
        );
    }

    fn check_incoming_ip(&self, ip: IpAddr) -> Result<(), IncomingError> {
        let blocked = if self.blocklist.has(ip) {
            Some(IncomingError::Blocklisted(ip))
        } else if self.allowlist.as_ref().is_some_and(|l| !l.has(ip)) {
            Some(IncomingError::NotAllowlisted(ip))
        } else {
            None
        };
        match blocked {
            Some(error) => {
                self.stats
                    .counters
                    .blocked_incoming
                    .fetch_add(1, Ordering::Relaxed);
                Err(error)
            }
            None => Ok(()),
        }
    }

    /// Tell an MSE connection from a plain one, and for an MSE one do the handshake.
    ///
    /// The first bytes are read without losing them: a plain connection starts with the
    /// BitTorrent handshake's length and protocol string (20 bytes), and the start of an MSE one
    /// is random, so it is known to be MSE at the first byte that is wrong. What was read is
    /// given back in front of the connection.
    async fn start_incoming_connection(
        &self,
        mut reader: BoxAsyncReadVectored,
        mut writer: BoxAsyncWrite,
        rwtimeout: Duration,
    ) -> Result<Started, IncomingError> {
        let options = self.peer_opts.encryption.unwrap_or_default();
        let (is_mse, prefix) = read_start(&mut reader, rwtimeout).await?;
        match (is_mse, options.policy) {
            (true, EncryptionPolicy::Disabled) => return Err(IncomingError::MseNotAllowed),
            (false, EncryptionPolicy::Required) => return Err(IncomingError::PlainNotAllowed),
            _ => {}
        }
        let mut reader: BoxAsyncReadVectored =
            Box::new(MseReader::replay(prefix, reader).into_vectored_compat());
        if !is_mse {
            return Ok(Started {
                reader,
                writer,
                encryption: PeerEncryption::None,
                mse_torrent: None,
            });
        }
        let (established, mse_torrent) =
            self.receive_mse(&mut reader, &mut writer, &options).await?;
        let encrypted = peer_encryption::apply(established, reader, writer);
        trace!(
            encryption = ?encrypted.encryption,
            "MSE handshake done for {:?}",
            encrypted.skey
        );
        Ok(Started {
            reader: encrypted.reader,
            writer: encrypted.writer,
            encryption: encrypted.encryption,
            mse_torrent: Some(mse_torrent),
        })
    }

    /// The MSE handshake of a connection that is known to be one. The peer names the torrent by
    /// a hash of the shared secret and the torrent's id, which can only be tested, so every
    /// protocol id of every torrent is tried (the v1 hash and the truncated v2 hash: a hybrid has
    /// both).
    async fn receive_mse(
        &self,
        reader: &mut BoxAsyncReadVectored,
        writer: &mut BoxAsyncWrite,
        options: &EncryptionOptions,
    ) -> Result<
        (
            mse::handshake::Established,
            (TorrentId, Arc<ManagedTorrent>),
        ),
        IncomingError,
    > {
        let mut matched = None;
        let result = mse::handshake::receive(
            reader,
            writer,
            |is_it| {
                // The lock is taken and released inside this call, which does not wait.
                let db = self.db.read();
                for (id, torrent) in db.torrents.iter() {
                    for protocol_id in torrent.info_hashes().protocol_ids() {
                        if is_it(&protocol_id.0) {
                            matched = Some((*id, torrent.clone()));
                            return Some(protocol_id.0);
                        }
                    }
                }
                None
            },
            options,
        )
        .await;
        let counters = &self.stats.counters;
        match result {
            Ok(established) => {
                counters.mse_incoming.fetch_add(1, Ordering::Relaxed);
                // `receive` only succeeds when the lookup found a torrent.
                let matched = matched.ok_or(IncomingError::Mse(mse::MseError::UnknownTorrent))?;
                Ok((established, matched))
            }
            Err(error) => {
                counters.mse_incoming_failed.fetch_add(1, Ordering::Relaxed);
                Err(IncomingError::Mse(error))
            }
        }
    }

    async fn check_incoming_connection(
        self: Arc<Self>,
        addr: SocketAddr,
        kind: ConnectionKind,
        reader: BoxAsyncReadVectored,
        writer: BoxAsyncWrite,
    ) -> Result<(Arc<TorrentStateLive>, CheckedIncomingConnection), IncomingError> {
        let rwtimeout = self
            .peer_opts
            .read_write_timeout
            .unwrap_or_else(|| Duration::from_secs(10));

        self.check_incoming_ip(addr.ip())?;

        let Started {
            mut reader,
            writer,
            encryption,
            mse_torrent,
        } = self
            .start_incoming_connection(reader, writer, rwtimeout)
            .await?;

        let mut read_buf = ReadBuf::new();
        let h = read_buf
            .read_handshake(&mut reader, rwtimeout)
            .await
            .map_err(IncomingError::ReadHandshake)?;
        trace!("received handshake from {addr}: {:?}", h);

        if h.peer_id == self.peer_id {
            return Err(IncomingError::ConnectingToOurselves);
        }

        let (id, torrent) = match mse_torrent {
            // The handshake must be about the torrent the peer asked for when it started MSE.
            Some((id, torrent)) => {
                if !torrent.info_hashes().matches(h.info_hash) {
                    return Err(IncomingError::HandshakeIsNotTheMseTorrent {
                        handshake: h.info_hash,
                        torrent: id,
                    });
                }
                (id, torrent)
            }
            None => self
                .db
                .read()
                .torrents
                .iter()
                // Any of the torrent's protocol ids: the v1 hash or the truncated v2 hash. The
                // connection answers with the id the peer used.
                .find(|(_, t)| t.info_hashes().matches(h.info_hash))
                .map(|(id, t)| (*id, t.clone()))
                .ok_or(IncomingError::UnknownTorrent(h.info_hash))?,
        };

        let live = torrent
            .live_wait_initializing(Duration::from_secs(5))
            .await
            .ok_or(IncomingError::TorrentNotLive(id))?;

        Ok((
            live,
            CheckedIncomingConnection {
                addr,
                reader,
                writer,
                kind,
                handshake: h,
                read_buf,
                encryption,
            },
        ))
    }

    pub(super) async fn task_listener<A: Accept>(
        self: Arc<Self>,
        l: A,
        max_pending_incoming_handshake_checks: usize,
    ) -> anyhow::Result<()> {
        let mut futs = FuturesUnordered::new();
        let session = Arc::downgrade(&self);
        drop(self);

        loop {
            tokio::select! {
                r = l.accept(), if futs.len() < max_pending_incoming_handshake_checks => {
                    match r {
                        Ok((addr, (read, write))) => {
                            trace!("accepted connection from {addr}");
                            let session = session.upgrade().context("session is dead")?;
                            let span = debug_span!(parent: session.rs(), "incoming", addr=%addr);
                            futs.push(
                                session.check_incoming_connection(addr, A::KIND, Box::new(read), Box::new(write))
                                    .map_err(|e| {
                                        debug!("error checking incoming connection: {e:#}");
                                        e
                                    })
                                    .instrument(span)
                            );
                        }
                        Err(e) => {
                            warn!("error accepting: {e:#}");
                            // Whatever is the reason, ensure we are not stuck trying to
                            // accept indefinitely.
                            tokio::time::sleep(Duration::from_secs(10)).await;
                            continue
                        }
                    }
                },
                Some(result) = futs.next(), if !futs.is_empty() => {
                    if let Ok((live, checked)) = result {
                        let (addr, kind) = (checked.addr, checked.kind);
                        if let Err(e) = live.add_incoming_peer(checked) {
                            warn!(?addr, ?kind, "error handing over incoming connection: {e:#}");
                        }
                    }
                },
            }
        }
    }

    async fn task_upnp_port_forwarder(
        port: u16,
        bind_device: Option<BindDevice>,
        forward_udp: bool,
    ) -> anyhow::Result<()> {
        use librqbit_upnp::PortProtocol;
        // A TCP mapping does not make the uTP socket reachable: map UDP too
        // whenever the listener accepts uTP on the same port.
        let protocols = if forward_udp {
            vec![PortProtocol::Tcp, PortProtocol::Udp]
        } else {
            vec![PortProtocol::Tcp]
        };
        let pf = librqbit_upnp::UpnpPortForwarder::new(vec![port], None, bind_device)?
            .with_protocols(protocols)?;
        pf.run_forever().await
    }
}
