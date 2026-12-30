use std::{net::SocketAddr, sync::Arc, sync::atomic::Ordering, time::Duration};

use anyhow::{Context, bail};
use futures::{StreamExt, TryFutureExt, stream::FuturesUnordered};
use librqbit_dualstack_sockets::TcpListener;
use librqbit_utp::{BindDevice, UtpSocketUdp};
use peer_binary_protocol::Handshake;
use tracing::{Instrument, debug, debug_span, info, trace, warn};

use super::Session;
use crate::{
    listen::{Accept, ListenResult},
    read_buf::ReadBuf,
    stream_connect::ConnectionKind,
    torrent_state::TorrentStateLive,
    type_aliases::{BoxAsyncReadVectored, BoxAsyncWrite},
};

pub(crate) struct CheckedIncomingConnection {
    pub kind: ConnectionKind,
    pub addr: SocketAddr,
    pub reader: BoxAsyncReadVectored,
    pub writer: BoxAsyncWrite,
    pub read_buf: ReadBuf,
    pub handshake: Handshake,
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

    async fn check_incoming_connection(
        self: Arc<Self>,
        addr: SocketAddr,
        kind: ConnectionKind,
        mut reader: BoxAsyncReadVectored,
        writer: BoxAsyncWrite,
    ) -> anyhow::Result<(Arc<TorrentStateLive>, CheckedIncomingConnection)> {
        let rwtimeout = self
            .peer_opts
            .read_write_timeout
            .unwrap_or_else(|| Duration::from_secs(10));

        let incoming_ip = addr.ip();
        if self.blocklist.has(incoming_ip) {
            self.stats
                .counters
                .blocked_incoming
                .fetch_add(1, Ordering::Relaxed);
            bail!("Incoming ip {incoming_ip} is in blocklist");
        }
        if self.allowlist.as_ref().is_some_and(|l| !l.has(incoming_ip)) {
            self.stats
                .counters
                .blocked_incoming
                .fetch_add(1, Ordering::Relaxed);
            bail!("Incoming ip {incoming_ip} is not in allowlist");
        }

        let mut read_buf = ReadBuf::new();
        let h = read_buf
            .read_handshake(&mut reader, rwtimeout)
            .await
            .context("error reading handshake")?;
        trace!("received handshake from {addr}: {:?}", h);

        if h.peer_id == self.peer_id {
            bail!("seems like we are connecting to ourselves, ignoring");
        }

        let (id, torrent) = self
            .db
            .read()
            .torrents
            .iter()
            // Any of the torrent's protocol ids: the v1 hash or the truncated v2 hash. The
            // connection answers with the id the peer used.
            .find(|(_, t)| t.info_hashes().matches(h.info_hash))
            .map(|(id, t)| (*id, t.clone()))
            .with_context(|| format!("didn't find a matching torrent {:?}", h.info_hash))?;

        let live = torrent
            .live_wait_initializing(Duration::from_secs(5))
            .await
            .with_context(|| format!("torrent {id} is not live, ignoring connection"))?;

        Ok((
            live,
            CheckedIncomingConnection {
                addr,
                reader,
                writer,
                kind,
                handshake: h,
                read_buf,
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
