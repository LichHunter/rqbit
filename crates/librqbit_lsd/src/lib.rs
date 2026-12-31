#![allow(clippy::needless_return)]

use std::{
    future::{Future, poll_fn},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
    time::Instant,
};

use anyhow::Context;
use futures::Stream;
use librqbit_core::{Id20, spawn_utils::spawn_with_cancel};
use librqbit_dualstack_sockets::{BindDevice, MulticastUdpSocket};
use parking_lot::Mutex;
use tokio::sync::{Notify, mpsc};
use tokio_util::sync::CancellationToken;
use tracing::{debug_span, trace};

mod protocol;
mod scheduler;

use protocol::{MAX_PACKET_BYTES, encode_announce, parse_announce};
use scheduler::{Generation, Scheduler};

const LSD_PORT: u16 = 6771;
const LSD_IPV4: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(239, 192, 152, 143), LSD_PORT);
const LSD_IPV6: SocketAddrV6 = SocketAddrV6::new(
    Ipv6Addr::new(0xff15, 0, 0, 0, 0, 0, 0xefc0, 0x988f),
    LSD_PORT,
    0,
    0,
);

struct LocalServiceDiscoveryInner {
    scheduler: Arc<Mutex<Scheduler>>,
    wake: Arc<Notify>,
    cancel_token: CancellationToken,
}

impl Drop for LocalServiceDiscoveryInner {
    fn drop(&mut self) {
        self.cancel_token.cancel();
        self.scheduler.lock().clear();
    }
}

#[derive(Clone)]
pub struct LocalServiceDiscovery {
    inner: Arc<LocalServiceDiscoveryInner>,
}

#[derive(Default)]
pub struct LocalServiceDiscoveryOptions<'a> {
    pub cancel_token: CancellationToken,
    pub cookie: Option<u32>,
    pub bind_device: Option<&'a BindDevice>,
}

struct WorkerGuard {
    scheduler: Arc<Mutex<Scheduler>>,
    cancel_token: CancellationToken,
}

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        self.cancel_token.cancel();
        self.scheduler.lock().clear();
    }
}

struct AddrStream {
    info_hash: Id20,
    generation: Generation,
    rx: mpsc::Receiver<SocketAddr>,
    lsd: LocalServiceDiscovery,
}

impl Stream for AddrStream {
    type Item = SocketAddr;

    fn poll_next(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
    ) -> Poll<Option<Self::Item>> {
        return self.rx.poll_recv(context);
    }
}

impl Drop for AddrStream {
    fn drop(&mut self) {
        self.lsd
            .inner
            .scheduler
            .lock()
            .unregister(self.info_hash, &self.generation);
        self.lsd.inner.wake.notify_one();
    }
}

impl LocalServiceDiscovery {
    pub async fn new(opts: LocalServiceDiscoveryOptions<'_>) -> anyhow::Result<Self> {
        let socket = MulticastUdpSocket::new(
            (Ipv6Addr::UNSPECIFIED, LSD_PORT).into(),
            LSD_IPV4,
            LSD_IPV6,
            None,
            opts.bind_device,
        )
        .await
        .context("error binding LSD socket")?;
        let cookie = opts.cookie.unwrap_or_else(rand::random).to_string();
        let cancel_token = opts.cancel_token.child_token();
        let scheduler = Arc::new(Mutex::new(Scheduler::default()));
        let wake = Arc::new(Notify::new());
        let worker_guard = WorkerGuard {
            scheduler: scheduler.clone(),
            cancel_token: cancel_token.clone(),
        };
        let worker_scheduler = scheduler.clone();
        let worker_wake = wake.clone();

        spawn_with_cancel(
            debug_span!("lsd"),
            "lsd",
            cancel_token.clone(),
            async move {
                let _worker_guard = worker_guard;
                return run_worker(socket, worker_scheduler, worker_wake, cookie).await;
            },
        );

        return Ok(Self {
            inner: Arc::new(LocalServiceDiscoveryInner {
                scheduler,
                wake,
                cancel_token,
            }),
        });
    }

    pub fn announce(
        &self,
        info_hash: Id20,
        announce_port: Option<u16>,
    ) -> impl Stream<Item = SocketAddr> + Send + Sync + 'static {
        return self.announce_all(&[info_hash], announce_port).remove(0);
    }

    /// `announce` for several ids of one torrent (a hybrid has two), one stream per id, in order.
    ///
    /// The ids are registered together, before the worker can plan anything. Registered one after
    /// the other, the worker could wake in between and send the first id alone; the second would
    /// then wait for the next send slot, a minute later.
    pub fn announce_all(
        &self,
        info_hashes: &[Id20],
        announce_port: Option<u16>,
    ) -> Vec<impl Stream<Item = SocketAddr> + Send + Sync + 'static + use<>> {
        let announce_port = announce_port.filter(|port| *port != 0);
        let streams = {
            let mut scheduler = self.inner.scheduler.lock();
            let now = Instant::now();
            let cancelled = self.inner.cancel_token.is_cancelled();
            info_hashes
                .iter()
                .map(|&info_hash| {
                    let (generation, rx) = scheduler.register(info_hash, announce_port, now);
                    if cancelled {
                        scheduler.unregister(info_hash, &generation);
                    }
                    return AddrStream {
                        info_hash,
                        generation,
                        rx,
                        lsd: self.clone(),
                    };
                })
                .collect()
        };
        self.inner.wake.notify_one();
        return streams;
    }
}

async fn run_worker(
    socket: MulticastUdpSocket,
    scheduler: Arc<Mutex<Scheduler>>,
    wake: Arc<Notify>,
    cookie: String,
) -> anyhow::Result<()> {
    let mut buffer = [0u8; MAX_PACKET_BYTES + 1];
    loop {
        let planned = scheduler.lock().plan(Instant::now(), &cookie);
        if let Some(batch) = planned {
            let hashes = batch.hashes();
            let make_payload = |options: &librqbit_dualstack_sockets::MulticastOpts| {
                return Some(encode_announce(
                    &hashes,
                    batch.port,
                    options.mcast_addr().is_ipv6(),
                    &cookie,
                ));
            };
            let send = socket.try_send_mcast_everywhere(&make_payload);
            tokio::pin!(send);
            let guarded_send = poll_fn(|context| {
                let _guard = scheduler.lock();
                if !batch.is_current() {
                    return Poll::Ready(());
                }
                return send.as_mut().poll(context);
            });
            tokio::pin!(guarded_send);
            loop {
                tokio::select! {
                    biased;
                    _ = &mut guarded_send => break,
                    _ = wake.notified() => {
                        if !batch.is_current() {
                            break;
                        }
                    },
                }
            }
            scheduler.lock().finish_batch(Instant::now());
            continue;
        }

        let deadline = scheduler.lock().next_deadline();
        let wait = async {
            match deadline {
                Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            _ = wake.notified() => {},
            _ = wait => {},
            received = socket.recv_from(&mut buffer) => {
                let (size, source) = received.context("error receiving LSD announce")?;
                match parse_announce(&buffer[..size]) {
                    Ok(message) => {
                        scheduler.lock().observe(&message, source, cookie.as_bytes(), Instant::now());
                    }
                    Err(error) => trace!(?source, "invalid LSD announce: {error:#}"),
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dropped_stream_deregisters_but_dropped_replacement_does_not_remove_current() {
        let lsd = LocalServiceDiscovery {
            inner: Arc::new(LocalServiceDiscoveryInner {
                scheduler: Default::default(),
                wake: Arc::new(Notify::new()),
                cancel_token: CancellationToken::new(),
            }),
        };
        let hash = Id20::new([1; 20]);
        let first = lsd.announce(hash, Some(9000));
        let second = lsd.announce(hash, Some(9001));
        drop(first);
        let planned = lsd
            .inner
            .scheduler
            .lock()
            .plan(Instant::now(), "cookie")
            .unwrap();
        assert_eq!(planned.port, 9001);
        assert!(planned.is_current());
        drop(second);
        assert!(!planned.is_current());
        assert!(lsd.inner.scheduler.lock().next_deadline().is_none());
    }

    #[test]
    fn announce_all_registers_every_id_before_anything_can_be_planned() {
        let lsd = LocalServiceDiscovery {
            inner: Arc::new(LocalServiceDiscoveryInner {
                scheduler: Default::default(),
                wake: Arc::new(Notify::new()),
                cancel_token: CancellationToken::new(),
            }),
        };
        let (first, second) = (Id20::new([1; 20]), Id20::new([2; 20]));
        let _streams = lsd.announce_all(&[first, second], Some(9000));
        let planned = lsd
            .inner
            .scheduler
            .lock()
            .plan(Instant::now(), "cookie")
            .unwrap();
        assert_eq!(planned.hashes(), vec![first, second]);
        assert_eq!(planned.port, 9000);
        // The one send slot is taken; an id registered afterwards on its own waits for the next.
        let _late = lsd.announce(Id20::new([3; 20]), Some(9000));
        assert!(
            lsd.inner
                .scheduler
                .lock()
                .plan(Instant::now(), "cookie")
                .is_none()
        );
    }

    #[test]
    fn zero_and_absent_ports_only_listen() {
        let lsd = LocalServiceDiscovery {
            inner: Arc::new(LocalServiceDiscoveryInner {
                scheduler: Default::default(),
                wake: Arc::new(Notify::new()),
                cancel_token: CancellationToken::new(),
            }),
        };
        let _zero = lsd.announce(Id20::new([1; 20]), Some(0));
        let _absent = lsd.announce(Id20::new([2; 20]), None);
        assert!(
            lsd.inner
                .scheduler
                .lock()
                .plan(Instant::now(), "cookie")
                .is_none()
        );
        assert!(lsd.inner.scheduler.lock().next_deadline().is_none());
    }

    #[test]
    fn registration_after_cancellation_closes_immediately() {
        let cancel_token = CancellationToken::new();
        cancel_token.cancel();
        let lsd = LocalServiceDiscovery {
            inner: Arc::new(LocalServiceDiscoveryInner {
                scheduler: Default::default(),
                wake: Arc::new(Notify::new()),
                cancel_token,
            }),
        };
        let mut stream = Box::pin(lsd.announce(Id20::new([1; 20]), Some(1234)));
        let waker = futures::task::noop_waker();
        let mut context = TaskContext::from_waker(&waker);
        assert_eq!(stream.as_mut().poll_next(&mut context), Poll::Ready(None));
        assert!(lsd.inner.scheduler.lock().next_deadline().is_none());
    }
}
