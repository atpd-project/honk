//! Destination-sharded async TCP driver backed by the unified [`crate::TcpStack`].

use std::future::Future as _;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot};

use crate::{Admit, Congestion, Egress, NetStream, StackConfig, TcpConfig, TcpStack};

use super::L3PacketSink;

const MAX_QUEUED_INBOUND: usize = 4096;
const EPHEMERAL_PORT_START: u16 = 10_000;
const EPHEMERAL_PORT_SPAN: u16 = 50_000;

/// An inbound passive TCP connection accepted by [`super::ShardedNetstack`].
pub struct InboundTcpConn {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub stream: NetstackTcpStream,
}

/// Async TCP stream owned by a [`super::ShardedNetstack`] shard, backed by [`NetStream`].
pub struct NetstackTcpStream {
    inner: NetStream,
}

impl std::fmt::Debug for NetstackTcpStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetstackTcpStream")
            .field("local_addr", &self.inner.local_addr())
            .field("peer_addr", &self.inner.peer_addr())
            .finish()
    }
}

impl NetstackTcpStream {
    pub(crate) fn new(inner: NetStream) -> Self {
        Self { inner }
    }

    pub fn local_port(&self) -> u16 {
        self.inner.local_addr().port()
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.inner.peer_addr()
    }
}

impl AsyncRead for NetstackTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for NetstackTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_shutdown_flushed(cx)
    }
}

enum CtrlCmd {
    Dial {
        src_ip: IpAddr,
        local_port: u16,
        dst: SocketAddr,
        reply: oneshot::Sender<io::Result<NetStream>>,
    },
    Shutdown,
}

struct BatchEgress {
    scratch: Vec<u8>,
    out: Vec<Bytes>,
}

impl BatchEgress {
    fn new(mtu: usize) -> Self {
        Self {
            scratch: vec![0u8; mtu.max(1280)],
            out: Vec::with_capacity(32),
        }
    }

    fn flush(&mut self, sink: &dyn L3PacketSink) {
        if !self.out.is_empty() {
            let _ = sink.send_packets(&self.out);
            self.out.clear();
        }
    }
}

impl Egress for BatchEgress {
    fn send(&mut self, build: &mut dyn FnMut(&mut [u8]) -> Option<usize>) -> bool {
        if let Some(len) = build(&mut self.scratch)
            && let Some(slice) = self.scratch.get(..len)
        {
            self.out.push(Bytes::copy_from_slice(slice));
        }
        true
    }
}

pub(crate) struct TcpShard {
    inbound_tx: mpsc::Sender<Bytes>,
    ctrl_tx: mpsc::UnboundedSender<CtrlCmd>,
    closed: AtomicBool,
    active_timers: Arc<AtomicUsize>,
    next_port: AtomicU16,
    join: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl TcpShard {
    pub(crate) fn spawn(
        shard_idx: usize,
        _shard_count: usize,
        mtu: u16,
        sink: Arc<dyn L3PacketSink>,
        inbound_tcp_tx: Option<mpsc::Sender<InboundTcpConn>>,
    ) -> Arc<Self> {
        let (inbound_tx, inbound_rx) = mpsc::channel(MAX_QUEUED_INBOUND);
        let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel();
        let active_timers = Arc::new(AtomicUsize::new(0));
        let timers_clone = Arc::clone(&active_timers);

        let handle = tokio::spawn(run_shard(
            mtu,
            sink,
            inbound_tcp_tx,
            inbound_rx,
            ctrl_rx,
            timers_clone,
        ));

        let initial_offset = ((shard_idx as u16).wrapping_mul(1024)) % EPHEMERAL_PORT_SPAN;
        Arc::new(Self {
            inbound_tx,
            ctrl_tx,
            closed: AtomicBool::new(false),
            active_timers,
            next_port: AtomicU16::new(initial_offset),
            join: Mutex::new(Some(handle)),
        })
    }

    pub(crate) fn alloc_port(&self, _hint: u16) -> u16 {
        let off = self.next_port.fetch_add(1, Ordering::Relaxed) % EPHEMERAL_PORT_SPAN;
        EPHEMERAL_PORT_START + off
    }

    pub(crate) fn enqueue_dial(
        &self,
        src_ip: IpAddr,
        local_port: u16,
        dst: SocketAddr,
    ) -> oneshot::Receiver<io::Result<NetStream>> {
        let (tx, rx) = oneshot::channel();
        if self.closed.load(Ordering::Acquire) {
            let _ = tx.send(Err(io::Error::from(io::ErrorKind::NotConnected)));
            return rx;
        }
        if let Err(mpsc::error::SendError(CtrlCmd::Dial { reply, .. })) =
            self.ctrl_tx.send(CtrlCmd::Dial {
                src_ip,
                local_port,
                dst,
                reply: tx,
            })
        {
            let _ = reply.send(Err(io::Error::from(io::ErrorKind::NotConnected)));
        }
        rx
    }

    pub(crate) fn enqueue_inbound(&self, pkt: Bytes) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let _ = self.inbound_tx.try_send(pkt);
    }

    pub(crate) fn active_timer_count(&self) -> usize {
        self.active_timers.load(Ordering::Relaxed)
    }

    pub(crate) async fn shutdown(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            let _ = self.ctrl_tx.send(CtrlCmd::Shutdown);
        }
        let handle = self.join.lock().take();
        if let Some(h) = handle {
            let _ = h.await;
        }
    }
}

async fn run_shard(
    mtu: u16,
    sink: Arc<dyn L3PacketSink>,
    inbound_tcp_tx: Option<mpsc::Sender<InboundTcpConn>>,
    mut inbound_rx: mpsc::Receiver<Bytes>,
    mut ctrl_rx: mpsc::UnboundedReceiver<CtrlCmd>,
    active_timers: Arc<AtomicUsize>,
) {
    let mtu_usize = usize::from(mtu.max(576));
    let mut stack = TcpStack::new(StackConfig {
        tcp: TcpConfig {
            mtu: mtu_usize,
            congestion: Congestion::Bbr,
            ..TcpConfig::default()
        },
        ..StackConfig::default()
    });
    let mut egress = BatchEgress::new(mtu_usize);
    let mut sleep = Box::pin(tokio::time::sleep(Duration::from_secs(3600)));
    let mut armed_deadline: Option<u64> = None;

    std::future::poll_fn(|cx| {
        stack.register_waker(cx.waker());

        loop {
            match ctrl_rx.poll_recv(cx) {
                Poll::Ready(Some(CtrlCmd::Dial {
                    src_ip,
                    local_port,
                    dst,
                    reply,
                })) => {
                    let res =
                        stack.connect(SocketAddr::new(src_ip, local_port), dst, Congestion::Bbr);
                    let _ = reply.send(res);
                }
                Poll::Ready(Some(CtrlCmd::Shutdown)) | Poll::Ready(None) => {
                    stack.shutdown(&mut egress);
                    egress.flush(&*sink);
                    active_timers.store(0, Ordering::Relaxed);
                    return Poll::Ready(());
                }
                Poll::Pending => break,
            }
        }

        while let Poll::Ready(Some(pkt)) = inbound_rx.poll_recv(cx) {
            if let Ok(view) = crate::wire::parse_ip(&pkt) {
                let accept_passive = inbound_tcp_tx.is_some();
                let _ = stack.input(
                    view.src,
                    view.dst,
                    view.l4,
                    &mut egress,
                    |_local, _remote| {
                        if accept_passive {
                            Admit::Accept(0)
                        } else {
                            Admit::Reject
                        }
                    },
                );
            }
        }

        let next_deadline = stack.poll(&mut egress);
        egress.flush(&*sink);

        if let Some(tx) = &inbound_tcp_tx {
            while let Some(acc) = stack.take_accepted() {
                let _ = tx.try_send(InboundTcpConn {
                    src: acc.remote,
                    dst: acc.local,
                    stream: NetstackTcpStream::new(acc.stream),
                });
            }
        }

        active_timers.store(stack.timer_count(), Ordering::Relaxed);

        if let Some(at) = next_deadline {
            if armed_deadline != Some(at) {
                sleep.as_mut().reset(stack.instant_at(at));
                armed_deadline = Some(at);
            }
            if sleep.as_mut().poll(cx).is_ready() {
                armed_deadline = None;
                cx.waker().wake_by_ref();
            }
        } else {
            armed_deadline = None;
        }

        Poll::Pending
    })
    .await;
}
