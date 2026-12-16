//! Sharded active-dial RFC 9293 TCP state machine and `AsyncRead`/`AsyncWrite` stream.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use ring::rand::{SecureRandom as _, SystemRandom};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::JoinHandle;

use super::L3PacketSink;
use super::bbr::BbrState;
use super::ring::{RecvRing, SendRing};
use super::wheel::{TimerId, TimerKind, TimerWheel};
use super::wire::{
    ParsedTcp, TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, TcpOptions, TcpPacketSpec,
    encode_tcp_packet, seq_ge,
};

const MAX_RECV_BUF: usize = 65_535;
const MAX_SEND_BUF: usize = 512 * 1024;
const TX_BATCH_LIMIT: usize = 32;
const SYN_RTO_MS: u64 = 150;
const PERSIST_INITIAL_MS: u64 = 25;
const TIME_WAIT_MS: u64 = 50;
const FIN_WAIT2_ORPHAN_GRACE_MS: u64 = 2000;
const SERVICE_YIELD_PASS_LIMIT: usize = 32;
/// `MAX_RECV_BUF` fits an unscaled window; advertising a nonzero shift would let peers overrun it.
const OUR_WSCALE: u8 = 0;
const MAX_SYN_RETRIES: u8 = 6;
const MAX_RTO_RETRIES: u8 = 8;
const MAX_RTO_BACKOFF_MS: u64 = 60_000;
const MAX_HALF_OPEN_PER_SHARD: usize = 256;
const MAX_QUEUED_INBOUND: usize = 4096;
const EPHEMERAL_PORT_BASE: u16 = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TcpState {
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    Closing,
    TimeWait,
    CloseWait,
    LastAck,
    Closed,
}

type TcpTuple = (IpAddr, u16, IpAddr, u16);

/// An accepted inbound userspace TCP stream created by a remote peer's `SYN`.
pub struct InboundTcpConn {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub stream: NetstackTcpStream,
}

#[derive(Default)]
struct ConnIo {
    write_buf: VecDeque<u8>,
    read_buf: VecDeque<u8>,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
    write_shutdown: bool,
    dropped: bool,
    fin_acked: bool,
    remote_eof: bool,
    window_reopened: bool,
    err: Option<io::ErrorKind>,
}

struct ConnShared {
    conn_id: u64,
    local_port: u16,
    dst: SocketAddr,
    io: Mutex<ConnIo>,
    notify_shard: Arc<Notify>,
    wake_flag: Arc<AtomicBool>,
    pending_conns: Arc<Mutex<Vec<u64>>>,
}

impl ConnShared {
    fn signal_shard(&self) {
        self.pending_conns.lock().push(self.conn_id);
        self.wake_flag.store(true, Ordering::Release);
        self.notify_shard.notify_one();
    }
}

/// Active-dial userspace TCP stream backed by a destination-hashed [`TcpShard`].
pub struct NetstackTcpStream {
    shared: Arc<ConnShared>,
}

impl NetstackTcpStream {
    pub fn local_port(&self) -> u16 {
        self.shared.local_port
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.shared.dst
    }
}

impl std::fmt::Debug for NetstackTcpStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetstackTcpStream")
            .field("local_port", &self.local_port())
            .field("peer", &self.peer_addr())
            .finish()
    }
}

impl Drop for NetstackTcpStream {
    fn drop(&mut self) {
        let mut io = self.shared.io.lock();
        io.dropped = true;
        if !io.write_shutdown {
            io.write_shutdown = true;
        }
        drop(io);
        self.shared.signal_shard();
    }
}

impl AsyncRead for NetstackTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut io = self.shared.io.lock();
        if !io.read_buf.is_empty() {
            let before = io.read_buf.len();
            let take = buf.remaining().min(before);
            let (front, back) = io.read_buf.as_slices();
            let from_front = take.min(front.len());
            buf.put_slice(&front[..from_front]);
            buf.put_slice(&back[..take - from_front]);
            io.read_buf.drain(..take);
            // Announce the window once per descent through half, however small the reads.
            if before > MAX_RECV_BUF / 2 && io.read_buf.len() <= MAX_RECV_BUF / 2 {
                io.window_reopened = true;
                drop(io);
                self.shared.signal_shard();
            }
            return Poll::Ready(Ok(()));
        }
        if let Some(kind) = io.err {
            return Poll::Ready(Err(io::Error::from(kind)));
        }
        if io.remote_eof {
            return Poll::Ready(Ok(()));
        }
        io.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for NetstackTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut io = self.shared.io.lock();
        if let Some(kind) = io.err {
            return Poll::Ready(Err(io::Error::from(kind)));
        }
        if io.write_shutdown {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        let avail = MAX_SEND_BUF.saturating_sub(io.write_buf.len());
        if avail == 0 {
            io.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let take = avail.min(buf.len());
        io.write_buf.extend(&buf[..take]);
        drop(io);
        self.shared.signal_shard();
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut io = self.shared.io.lock();
        if let Some(kind) = io.err {
            return Poll::Ready(Err(io::Error::from(kind)));
        }
        if io.write_buf.is_empty() {
            return Poll::Ready(Ok(()));
        }
        io.write_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut io = self.shared.io.lock();
        if let Some(kind) = io.err {
            return Poll::Ready(Err(io::Error::from(kind)));
        }
        if !io.write_shutdown {
            io.write_shutdown = true;
            io.write_waker = Some(cx.waker().clone());
            drop(io);
            self.shared.signal_shard();
            return Poll::Pending;
        }
        if io.fin_acked {
            return Poll::Ready(Ok(()));
        }
        io.write_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

enum ShardCmd {
    Dial {
        src_ip: IpAddr,
        local_port: u16,
        dst: SocketAddr,
        ready_tx: oneshot::Sender<io::Result<NetstackTcpStream>>,
    },
    Inbound(Bytes),
    Shutdown,
}

pub(crate) struct TcpShard {
    notify: Arc<Notify>,
    wake_flag: Arc<AtomicBool>,
    pending_conns: Arc<Mutex<Vec<u64>>>,
    cmds: Mutex<VecDeque<ShardCmd>>,
    next_port: AtomicU16,
    closed: AtomicBool,
    active_timers: Arc<std::sync::atomic::AtomicUsize>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl TcpShard {
    pub(crate) fn spawn(
        shard_idx: usize,
        shard_count: usize,
        mtu: u16,
        sink: Arc<dyn L3PacketSink>,
        accept_tx: Option<mpsc::Sender<InboundTcpConn>>,
    ) -> Arc<Self> {
        let notify = Arc::new(Notify::new());
        let wake_flag = Arc::new(AtomicBool::new(false));
        let pending_conns = Arc::new(Mutex::new(Vec::new()));
        let active_timers = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let shard = Arc::new(Self {
            notify,
            wake_flag,
            pending_conns,
            cmds: Mutex::new(VecDeque::new()),
            next_port: AtomicU16::new(40000 + (shard_idx as u16) * 1000),
            closed: AtomicBool::new(false),
            active_timers,
            task: Mutex::new(None),
        });
        let worker_shard = shard.clone();
        let handle = tokio::spawn(run_shard_loop(
            worker_shard,
            shard_idx,
            shard_count,
            mtu,
            sink,
            accept_tx,
        ));
        *shard.task.lock() = Some(handle);
        shard
    }

    pub(crate) fn alloc_port(&self, _shard_idx: usize) -> u16 {
        let p = self.next_port.fetch_add(1, Ordering::Relaxed);
        EPHEMERAL_PORT_BASE + p % (u16::MAX - EPHEMERAL_PORT_BASE + 1)
    }

    pub(crate) fn enqueue_dial(
        &self,
        src_ip: IpAddr,
        local_port: u16,
        dst: SocketAddr,
    ) -> oneshot::Receiver<io::Result<NetstackTcpStream>> {
        let (tx, rx) = oneshot::channel();
        {
            let mut cmds = self.cmds.lock();
            if self.closed.load(Ordering::Acquire) {
                let _ = tx.send(Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "netstack shut down",
                )));
                return rx;
            }
            cmds.push_back(ShardCmd::Dial {
                src_ip,
                local_port,
                dst,
                ready_tx: tx,
            });
        }
        self.wake_flag.store(true, Ordering::Release);
        self.notify.notify_one();
        rx
    }

    pub(crate) fn enqueue_inbound(&self, pkt: Bytes) {
        {
            let mut cmds = self.cmds.lock();
            if self.closed.load(Ordering::Acquire) || cmds.len() >= MAX_QUEUED_INBOUND {
                return;
            }
            cmds.push_back(ShardCmd::Inbound(pkt));
        }
        self.wake_flag.store(true, Ordering::Release);
        self.notify.notify_one();
    }

    pub(crate) fn active_timer_count(&self) -> usize {
        self.active_timers.load(Ordering::Relaxed)
    }

    pub(crate) async fn shutdown(&self) {
        {
            let mut cmds = self.cmds.lock();
            self.closed.store(true, Ordering::Release);
            cmds.push_back(ShardCmd::Shutdown);
        }
        self.wake_flag.store(true, Ordering::Release);
        self.notify.notify_one();
        let handle = self.task.lock().take();
        if let Some(h) = handle {
            let _ = h.await;
        }
    }
}

struct TcpConn {
    conn_id: u64,
    local_port: u16,
    src_ip: IpAddr,
    dst: SocketAddr,
    state: TcpState,
    iss: u32,
    mss: usize,
    snd_wnd: usize,
    snd_wscale: u8,
    send_ring: SendRing,
    recv_ring: RecvRing,
    bbr: BbrState,
    fin_seq: Option<u32>,
    orphan_dropped: bool,
    persist_backoff_ms: u64,
    syn_retries: u8,
    rto_retries: u8,
    dial_tx: Option<oneshot::Sender<io::Result<NetstackTcpStream>>>,
    shared: Arc<ConnShared>,
    syn_timer: Option<TimerId>,
    rto_timer: Option<TimerId>,
    persist_timer: Option<TimerId>,
    pacing_timer: Option<TimerId>,
    timewait_timer: Option<TimerId>,
    orphan_timer: Option<TimerId>,
}

impl TcpConn {
    fn advertised_window(&self) -> u16 {
        let app_used = self.shared.io.lock().read_buf.len();
        let recv_used = self.recv_ring.readable_len();
        let free = MAX_RECV_BUF
            .saturating_sub(app_used + recv_used)
            .min(self.recv_ring.advertised_window());
        free.min(u16::MAX as usize) as u16
    }

    fn clear_all_timers(&mut self, wheel: &mut TimerWheel) {
        for slot in [
            &mut self.syn_timer,
            &mut self.rto_timer,
            &mut self.persist_timer,
            &mut self.pacing_timer,
            &mut self.timewait_timer,
            &mut self.orphan_timer,
        ] {
            if let Some(id) = slot.take() {
                wheel.cancel(id);
            }
        }
    }

    fn emit_segment(
        &self,
        seq: u32,
        ack: u32,
        flags: u8,
        options: TcpOptions,
        payload: &[u8],
        out: &mut Vec<Bytes>,
    ) {
        let win = if matches!(self.state, TcpState::SynSent | TcpState::SynReceived) {
            MAX_RECV_BUF as u16
        } else {
            self.advertised_window()
        };
        if let Some(pkt) = encode_tcp_packet(&TcpPacketSpec {
            src_ip: self.src_ip,
            dst_ip: self.dst.ip(),
            src_port: self.local_port,
            dst_port: self.dst.port(),
            seq,
            ack,
            flags,
            window: win,
            options: &options,
            payload,
        }) {
            out.push(Bytes::from(pkt));
        }
    }

    fn emit_ack(&self, out: &mut Vec<Bytes>) {
        let mut opts = TcpOptions::default();
        let sack = self.recv_ring.sack_blocks();
        if !sack.is_empty() {
            opts.sack_blocks = sack;
        }
        self.emit_segment(
            self.send_ring.nxt,
            self.recv_ring.rcv_nxt,
            TCP_ACK,
            opts,
            &[],
            out,
        );
    }
}

impl TcpConn {
    fn backed_off_rto_ms(&self) -> u64 {
        let base = self.bbr.rto().as_millis() as u64;
        (base << self.rto_retries.min(16)).min(MAX_RTO_BACKOFF_MS)
    }
}

fn syn_options(mss: usize) -> TcpOptions {
    TcpOptions {
        mss: Some(mss as u16),
        window_scale: Some(OUR_WSCALE),
        sack_permitted: true,
        ..Default::default()
    }
}

/// Fail the connection locally: wake the stream with `kind`, fail a pending dial, and mark it for pruning.
fn fail_conn(conn: &mut TcpConn, wheel: &mut TimerWheel, kind: io::ErrorKind) {
    conn.state = TcpState::Closed;
    conn.clear_all_timers(wheel);
    if let Some(dial_tx) = conn.dial_tx.take() {
        let _ = dial_tx.send(Err(io::Error::from(kind)));
    }
    let mut io = conn.shared.io.lock();
    io.err = Some(kind);
    if let Some(w) = io.read_waker.take() {
        w.wake();
    }
    if let Some(w) = io.write_waker.take() {
        w.wake();
    }
}

fn abort_conn(
    conn: &mut TcpConn,
    wheel: &mut TimerWheel,
    kind: io::ErrorKind,
    out: &mut Vec<Bytes>,
) {
    conn.emit_segment(
        conn.send_ring.nxt,
        conn.recv_ring.rcv_nxt,
        TCP_RST | TCP_ACK,
        TcpOptions::default(),
        &[],
        out,
    );
    fail_conn(conn, wheel, kind);
}

/// RFC 9293 §3.10.7.1 reset for a segment that matches no connection.
fn emit_reset_for_unknown(
    local: IpAddr,
    remote: IpAddr,
    tcp: &ParsedTcp<'_>,
    out: &mut Vec<Bytes>,
) {
    let (seq, ack, flags) = if (tcp.flags & TCP_ACK) != 0 {
        (tcp.ack, 0, TCP_RST)
    } else {
        let mut len = tcp.payload.len() as u32;
        if (tcp.flags & TCP_SYN) != 0 {
            len += 1;
        }
        if (tcp.flags & TCP_FIN) != 0 {
            len += 1;
        }
        (0, tcp.seq.wrapping_add(len), TCP_RST | TCP_ACK)
    };
    if let Some(pkt) = encode_tcp_packet(&TcpPacketSpec {
        src_ip: local,
        dst_ip: remote,
        src_port: tcp.dst_port,
        dst_port: tcp.src_port,
        seq,
        ack,
        flags,
        window: 0,
        options: &TcpOptions::default(),
        payload: &[],
    }) {
        out.push(Bytes::from(pkt));
    }
}

/// Move in-order bytes from the reassembly ring into the stream buffer and publish EOF.
fn deliver_ready(conn: &mut TcpConn) {
    let mut io = conn.shared.io.lock();
    let space = MAX_RECV_BUF.saturating_sub(io.read_buf.len());
    let avail = conn.recv_ring.readable_len().min(space);
    if avail > 0 {
        let mut tmp = vec![0u8; avail];
        let n = conn.recv_ring.drain_ready(&mut tmp);
        io.read_buf.extend(&tmp[..n]);
    }
    if conn.recv_ring.is_eof() {
        io.remote_eof = true;
    }
    if let Some(w) = io.read_waker.take() {
        w.wake();
    }
}

fn default_mss(src_ip: IpAddr, mtu: u16) -> usize {
    let hdr = if src_ip.is_ipv6() { 60 } else { 40 };
    usize::from(mtu).saturating_sub(hdr).max(256)
}

fn random_iss() -> u32 {
    let mut bytes = [0u8; 4];
    let _ = SystemRandom::new().fill(&mut bytes);
    u32::from_be_bytes(bytes)
}

async fn run_shard_loop(
    shard: Arc<TcpShard>,
    _shard_idx: usize,
    _shard_count: usize,
    mtu: u16,
    sink: Arc<dyn L3PacketSink>,
    accept_tx: Option<mpsc::Sender<InboundTcpConn>>,
) {
    let epoch = tokio::time::Instant::now();
    let mut wheel = TimerWheel::new(0);
    let mut conns: HashMap<u64, TcpConn> = HashMap::new();
    let mut by_tuple: HashMap<TcpTuple, u64> = HashMap::new();
    let mut next_conn_id: u64 = 1;
    let mut out_batch: Vec<Bytes> = Vec::with_capacity(TX_BATCH_LIMIT);
    let mut continuous_passes = 0usize;

    loop {
        shard.wake_flag.store(false, Ordering::Release);
        let now_ms = tokio::time::Instant::now()
            .saturating_duration_since(epoch)
            .as_millis() as u64;

        // 1. Drain shard commands
        let cmds: Vec<ShardCmd> = shard.cmds.lock().drain(..).collect();
        for cmd in cmds {
            match cmd {
                ShardCmd::Shutdown => {
                    by_tuple.clear();
                    for (_, mut c) in conns.drain() {
                        c.clear_all_timers(&mut wheel);
                        let mut io = c.shared.io.lock();
                        io.err = Some(io::ErrorKind::ConnectionAborted);
                        if let Some(w) = io.read_waker.take() {
                            w.wake();
                        }
                        if let Some(w) = io.write_waker.take() {
                            w.wake();
                        }
                    }
                    shard
                        .active_timers
                        .store(wheel.active_count(), Ordering::Relaxed);
                    return;
                }
                ShardCmd::Dial {
                    src_ip,
                    local_port,
                    dst,
                    ready_tx,
                } => {
                    let tuple = (src_ip, local_port, dst.ip(), dst.port());
                    if by_tuple.contains_key(&tuple) {
                        let _ = ready_tx.send(Err(io::Error::from(io::ErrorKind::AddrInUse)));
                        continue;
                    }
                    let conn_id = next_conn_id;
                    next_conn_id = next_conn_id.wrapping_add(1).max(1);
                    let iss = random_iss();
                    let mss = default_mss(src_ip, mtu);
                    let shared = Arc::new(ConnShared {
                        conn_id,
                        local_port,
                        dst,
                        io: Mutex::new(ConnIo::default()),
                        notify_shard: shard.notify.clone(),
                        wake_flag: shard.wake_flag.clone(),
                        pending_conns: shard.pending_conns.clone(),
                    });
                    let mut conn = TcpConn {
                        conn_id,
                        local_port,
                        src_ip,
                        dst,
                        state: TcpState::SynSent,
                        iss,
                        mss,
                        snd_wnd: 65535,
                        snd_wscale: 0,
                        send_ring: SendRing::new(iss, MAX_SEND_BUF),
                        recv_ring: RecvRing::new(0, MAX_RECV_BUF),
                        bbr: BbrState::new(mss, now_ms),
                        fin_seq: None,
                        orphan_dropped: false,
                        persist_backoff_ms: PERSIST_INITIAL_MS,
                        syn_retries: 0,
                        rto_retries: 0,
                        dial_tx: Some(ready_tx),
                        shared,
                        syn_timer: None,
                        rto_timer: None,
                        persist_timer: None,
                        pacing_timer: None,
                        timewait_timer: None,
                        orphan_timer: None,
                    };
                    conn.emit_segment(iss, 0, TCP_SYN, syn_options(mss), &[], &mut out_batch);
                    conn.syn_timer = Some(wheel.schedule(
                        now_ms + SYN_RTO_MS,
                        conn_id,
                        TimerKind::SynRetransmit,
                    ));
                    by_tuple.insert(tuple, conn_id);
                    conns.insert(conn_id, conn);
                }
                ShardCmd::Inbound(pkt) => {
                    if let Some(super::wire::DecodedPacket::Tcp { src, dst, tcp }) =
                        super::wire::parse_ip_packet(&pkt)
                    {
                        let tuple = (dst, tcp.dst_port, src, tcp.src_port);
                        if let Some(&conn_id) = by_tuple.get(&tuple)
                            && let Some(conn) = conns.get_mut(&conn_id)
                        {
                            handle_inbound_tcp(
                                conn,
                                &tcp,
                                now_ms,
                                mtu,
                                &mut wheel,
                                &mut out_batch,
                                accept_tx.as_ref(),
                            );
                            flush_conn_tx(conn, now_ms, &mut wheel, &mut out_batch);
                        } else if (tcp.flags & (TCP_SYN | TCP_ACK)) == TCP_SYN
                            && (tcp.flags & TCP_RST) == 0
                            && accept_tx.is_some()
                        {
                            let half_open = conns
                                .values()
                                .filter(|c| c.state == TcpState::SynReceived)
                                .count();
                            if half_open >= MAX_HALF_OPEN_PER_SHARD {
                                continue;
                            }
                            let conn_id = next_conn_id;
                            next_conn_id = next_conn_id.wrapping_add(1).max(1);
                            let iss = random_iss();
                            let peer_addr = SocketAddr::new(src, tcp.src_port);
                            let mss = tcp
                                .options
                                .mss
                                .map(usize::from)
                                .unwrap_or_else(|| default_mss(dst, mtu))
                                .min(default_mss(dst, mtu))
                                .max(256);
                            let snd_wscale = tcp.options.window_scale.unwrap_or(0);
                            // RFC 7323 §2.2: a SYN's window field is never scaled.
                            let snd_wnd = usize::from(tcp.window);
                            let shared = Arc::new(ConnShared {
                                conn_id,
                                local_port: tcp.dst_port,
                                dst: peer_addr,
                                io: Mutex::new(ConnIo::default()),
                                notify_shard: shard.notify.clone(),
                                wake_flag: shard.wake_flag.clone(),
                                pending_conns: shard.pending_conns.clone(),
                            });
                            let mut conn = TcpConn {
                                conn_id,
                                local_port: tcp.dst_port,
                                src_ip: dst,
                                dst: peer_addr,
                                state: TcpState::SynReceived,
                                iss,
                                mss,
                                snd_wnd,
                                snd_wscale,
                                send_ring: SendRing::new(iss, MAX_SEND_BUF),
                                recv_ring: RecvRing::new(tcp.seq, MAX_RECV_BUF),
                                bbr: BbrState::new(mss, now_ms),
                                fin_seq: None,
                                orphan_dropped: false,
                                persist_backoff_ms: PERSIST_INITIAL_MS,
                                syn_retries: 0,
                                rto_retries: 0,
                                dial_tx: None,
                                shared,
                                syn_timer: None,
                                rto_timer: None,
                                persist_timer: None,
                                pacing_timer: None,
                                timewait_timer: None,
                                orphan_timer: None,
                            };
                            conn.emit_segment(
                                iss,
                                tcp.seq.wrapping_add(1),
                                TCP_SYN | TCP_ACK,
                                syn_options(mss),
                                &[],
                                &mut out_batch,
                            );
                            conn.syn_timer = Some(wheel.schedule(
                                now_ms + SYN_RTO_MS,
                                conn_id,
                                TimerKind::SynRetransmit,
                            ));
                            by_tuple.insert(tuple, conn_id);
                            conns.insert(conn_id, conn);
                        } else if (tcp.flags & TCP_RST) == 0 {
                            emit_reset_for_unknown(dst, src, &tcp, &mut out_batch);
                        }
                    }
                }
            }
        }

        // 2. Drain coalesced stream write/window wakeups
        let io_conns: Vec<u64> = shard.pending_conns.lock().drain(..).collect();
        for conn_id in io_conns {
            if let Some(conn) = conns.get_mut(&conn_id) {
                let (reopened, dropped) = {
                    let mut io = conn.shared.io.lock();
                    let w = io.window_reopened;
                    io.window_reopened = false;
                    (w, io.dropped)
                };
                if dropped && !conn.orphan_dropped {
                    conn.orphan_dropped = true;
                    if matches!(conn.state, TcpState::FinWait1 | TcpState::FinWait2)
                        && conn.orphan_timer.is_none()
                    {
                        conn.orphan_timer = Some(wheel.schedule(
                            now_ms + FIN_WAIT2_ORPHAN_GRACE_MS,
                            conn_id,
                            TimerKind::OrphanGrace,
                        ));
                    }
                }
                if reopened {
                    deliver_ready(conn);
                    conn.emit_ack(&mut out_batch);
                }
                flush_conn_tx(conn, now_ms, &mut wheel, &mut out_batch);
            }
        }

        // 3. Advance 1ms timer wheel
        for (conn_id, kind, timer_id) in wheel.advance_to(now_ms) {
            let Some(conn) = conns.get_mut(&conn_id) else {
                continue;
            };
            match kind {
                TimerKind::SynRetransmit if conn.syn_timer == Some(timer_id) => {
                    conn.syn_timer = None;
                    if !matches!(conn.state, TcpState::SynSent | TcpState::SynReceived) {
                        continue;
                    }
                    if conn.syn_retries >= MAX_SYN_RETRIES {
                        abort_conn(conn, &mut wheel, io::ErrorKind::TimedOut, &mut out_batch);
                        continue;
                    }
                    conn.syn_retries += 1;
                    let (ack, flags) = if conn.state == TcpState::SynSent {
                        (0, TCP_SYN)
                    } else {
                        (conn.recv_ring.rcv_nxt, TCP_SYN | TCP_ACK)
                    };
                    conn.emit_segment(
                        conn.iss,
                        ack,
                        flags,
                        syn_options(conn.mss),
                        &[],
                        &mut out_batch,
                    );
                    conn.syn_timer = Some(wheel.schedule(
                        now_ms + (SYN_RTO_MS << conn.syn_retries),
                        conn_id,
                        TimerKind::SynRetransmit,
                    ));
                }
                TimerKind::Retransmit if conn.rto_timer == Some(timer_id) => {
                    conn.rto_timer = None;
                    if conn.send_ring.in_flight_bytes() == 0 {
                        continue;
                    }
                    if conn.rto_retries >= MAX_RTO_RETRIES {
                        abort_conn(conn, &mut wheel, io::ErrorKind::TimedOut, &mut out_batch);
                        continue;
                    }
                    let rto_ms = conn.backed_off_rto_ms();
                    // Count every expiry, so a peer that never ACKs reaches the abort.
                    conn.rto_retries += 1;
                    conn.send_ring.on_rto();
                    if let Some((seq, data)) = conn.send_ring.next_retransmit(now_ms, rto_ms) {
                        conn.emit_segment(
                            seq,
                            conn.recv_ring.rcv_nxt,
                            TCP_ACK | TCP_PSH,
                            TcpOptions::default(),
                            &data,
                            &mut out_batch,
                        );
                    } else if let Some(fs) = conn.fin_seq
                        && conn.send_ring.una == fs
                    {
                        // The FIN occupies sequence space but has no `sent` entry, so resend it here.
                        conn.emit_segment(
                            fs,
                            conn.recv_ring.rcv_nxt,
                            TCP_FIN | TCP_ACK,
                            TcpOptions::default(),
                            &[],
                            &mut out_batch,
                        );
                    }
                    conn.rto_timer = Some(wheel.schedule(
                        now_ms + conn.backed_off_rto_ms(),
                        conn_id,
                        TimerKind::Retransmit,
                    ));
                }
                TimerKind::ZeroWindowPersist if conn.persist_timer == Some(timer_id) => {
                    conn.persist_timer = None;
                    if conn.snd_wnd == 0
                        && (conn.send_ring.unsent_len() > 0
                            || !conn.shared.io.lock().write_buf.is_empty())
                    {
                        conn.emit_segment(
                            conn.send_ring.una.wrapping_sub(1),
                            conn.recv_ring.rcv_nxt,
                            TCP_ACK,
                            TcpOptions::default(),
                            &[],
                            &mut out_batch,
                        );
                        conn.persist_backoff_ms = (conn.persist_backoff_ms * 2).min(200);
                        conn.persist_timer = Some(wheel.schedule(
                            now_ms + conn.persist_backoff_ms,
                            conn_id,
                            TimerKind::ZeroWindowPersist,
                        ));
                    }
                }
                TimerKind::Pacing if conn.pacing_timer == Some(timer_id) => {
                    conn.pacing_timer = None;
                    flush_conn_tx(conn, now_ms, &mut wheel, &mut out_batch);
                }
                TimerKind::TimeWait if conn.timewait_timer == Some(timer_id) => {
                    conn.timewait_timer = None;
                    conn.state = TcpState::Closed;
                }
                TimerKind::OrphanGrace if conn.orphan_timer == Some(timer_id) => {
                    conn.orphan_timer = None;
                    conn.state = TcpState::Closed;
                }
                _ => {}
            }
        }

        // Prune Closed connections cleanly so timers never leak
        conns.retain(|_, c| {
            if c.state == TcpState::Closed {
                c.clear_all_timers(&mut wheel);
                by_tuple.remove(&(c.src_ip, c.local_port, c.dst.ip(), c.dst.port()));
                false
            } else {
                true
            }
        });

        // 4. Batched L3 packet emission
        if !out_batch.is_empty() {
            for chunk in out_batch.chunks(TX_BATCH_LIMIT) {
                let _ = sink.send_packets(chunk);
            }
            out_batch.clear();
        }

        shard
            .active_timers
            .store(wheel.active_count(), Ordering::Relaxed);

        // If pending work arrived during loop, loop right away (yielding periodically for fairness)
        if shard.wake_flag.load(Ordering::Acquire) || !shard.cmds.lock().is_empty() {
            continuous_passes += 1;
            if continuous_passes >= SERVICE_YIELD_PASS_LIMIT {
                continuous_passes = 0;
                tokio::task::yield_now().await;
            }
            continue;
        }
        continuous_passes = 0;
        if let Some(deadline_ms) = wheel.next_deadline() {
            let target = epoch + Duration::from_millis(deadline_ms);
            tokio::select! {
                _ = shard.notify.notified() => {}
                _ = tokio::time::sleep_until(target) => {}
            }
        } else {
            shard.notify.notified().await;
        }
    }
}

fn handle_inbound_tcp(
    conn: &mut TcpConn,
    tcp: &ParsedTcp<'_>,
    now_ms: u64,
    mtu: u16,
    wheel: &mut TimerWheel,
    out_batch: &mut Vec<Bytes>,
    accept_tx: Option<&mpsc::Sender<InboundTcpConn>>,
) {
    if (tcp.flags & TCP_RST) != 0 {
        // RFC 9293 §3.10.7 / RFC 5961 §3: only an exact-sequence RST resets; in-window ones get a challenge ACK.
        let acceptable = if conn.state == TcpState::SynSent {
            (tcp.flags & TCP_ACK) != 0 && tcp.ack == conn.iss.wrapping_add(1)
        } else if tcp.seq == conn.recv_ring.rcv_nxt {
            true
        } else {
            if (tcp.seq.wrapping_sub(conn.recv_ring.rcv_nxt) as usize) < MAX_RECV_BUF {
                conn.emit_ack(out_batch);
            }
            false
        };
        if acceptable {
            fail_conn(conn, wheel, io::ErrorKind::ConnectionReset);
        }
        return;
    }

    if conn.state == TcpState::SynSent {
        if (tcp.flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK)
            && tcp.ack == conn.iss.wrapping_add(1)
        {
            if let Some(id) = conn.syn_timer.take() {
                wheel.cancel(id);
            }
            conn.snd_wscale = tcp.options.window_scale.unwrap_or(0);
            // RFC 7323 §2.2: a SYN-ACK's window field is never scaled.
            conn.snd_wnd = usize::from(tcp.window);
            conn.mss = tcp
                .options
                .mss
                .map(usize::from)
                .unwrap_or(conn.mss)
                .min(default_mss(conn.src_ip, mtu))
                .max(256);
            conn.recv_ring = RecvRing::new(tcp.seq, MAX_RECV_BUF);
            conn.state = TcpState::Established;
            conn.emit_ack(out_batch);
            if let Some(dial_tx) = conn.dial_tx.take() {
                let _ = dial_tx.send(Ok(NetstackTcpStream {
                    shared: conn.shared.clone(),
                }));
            }
        }
        return;
    }

    if conn.state == TcpState::SynReceived {
        if (tcp.flags & TCP_SYN) != 0 && (tcp.flags & TCP_ACK) == 0 {
            conn.emit_segment(
                conn.iss,
                conn.recv_ring.rcv_nxt,
                TCP_SYN | TCP_ACK,
                syn_options(conn.mss),
                &[],
                out_batch,
            );
            return;
        }
        if (tcp.flags & TCP_ACK) != 0 && tcp.ack == conn.iss.wrapping_add(1) {
            if let Some(id) = conn.syn_timer.take() {
                wheel.cancel(id);
            }
            conn.snd_wnd = usize::from(tcp.window) << conn.snd_wscale;
            conn.state = TcpState::Established;
            let accepted = InboundTcpConn {
                src: conn.dst,
                dst: SocketAddr::new(conn.src_ip, conn.local_port),
                stream: NetstackTcpStream {
                    shared: conn.shared.clone(),
                },
            };
            if accept_tx.is_none_or(|tx| tx.try_send(accepted).is_err()) {
                conn.state = TcpState::Closed;
                conn.emit_segment(
                    conn.send_ring.nxt,
                    conn.recv_ring.rcv_nxt,
                    TCP_RST | TCP_ACK,
                    TcpOptions::default(),
                    &[],
                    out_batch,
                );
                return;
            }
        } else {
            return;
        }
    }

    conn.snd_wnd = usize::from(tcp.window) << conn.snd_wscale;
    if conn.snd_wnd > 0 {
        conn.persist_backoff_ms = PERSIST_INITIAL_MS;
        if let Some(id) = conn.persist_timer.take() {
            wheel.cancel(id);
        }
    }

    if (tcp.flags & TCP_ACK) != 0 {
        let rtt = conn.bbr.min_rtt_ms.max(4);
        let outcome = conn
            .send_ring
            .on_ack(tcp.ack, &tcp.options.sack_blocks, now_ms, rtt / 4 + 2);
        conn.bbr.on_ack(
            outcome.newly_acked,
            outcome.rtt_sample_ms,
            conn.send_ring.in_flight_bytes(),
            now_ms,
        );

        if outcome.newly_acked > 0 {
            conn.rto_retries = 0;
            if let Some(w) = conn.shared.io.lock().write_waker.take() {
                w.wake();
            }
            if conn.send_ring.in_flight_bytes() == 0
                && let Some(id) = conn.rto_timer.take()
            {
                wheel.cancel(id);
            }
        }

        if outcome.loss_detected {
            let rto_ms = conn.bbr.rto().as_millis() as u64;
            while let Some((seq, data)) = conn.send_ring.next_retransmit(now_ms, rto_ms) {
                conn.emit_segment(
                    seq,
                    conn.recv_ring.rcv_nxt,
                    TCP_ACK | TCP_PSH,
                    TcpOptions::default(),
                    &data,
                    out_batch,
                );
                if out_batch.len() >= TX_BATCH_LIMIT {
                    break;
                }
            }
        }

        if let Some(fs) = conn.fin_seq
            && seq_ge(tcp.ack, fs.wrapping_add(1))
        {
            {
                let mut io = conn.shared.io.lock();
                io.fin_acked = true;
                if let Some(w) = io.write_waker.take() {
                    w.wake();
                }
            }
            if let Some(id) = conn.rto_timer.take() {
                wheel.cancel(id);
            }
            match conn.state {
                TcpState::FinWait1 => {
                    conn.state = TcpState::FinWait2;
                    if conn.orphan_dropped && conn.orphan_timer.is_none() {
                        conn.orphan_timer = Some(wheel.schedule(
                            now_ms + FIN_WAIT2_ORPHAN_GRACE_MS,
                            conn.conn_id,
                            TimerKind::OrphanGrace,
                        ));
                    }
                }
                TcpState::Closing | TcpState::LastAck => {
                    conn.state = if conn.state == TcpState::Closing {
                        conn.timewait_timer = Some(wheel.schedule(
                            now_ms + TIME_WAIT_MS,
                            conn.conn_id,
                            TimerKind::TimeWait,
                        ));
                        TcpState::TimeWait
                    } else {
                        TcpState::Closed
                    };
                }
                _ => {}
            }
        }
    }

    let is_fin = (tcp.flags & TCP_FIN) != 0;
    let recv_outcome = conn.recv_ring.insert_segment(tcp.seq, tcp.payload, is_fin);

    if conn.recv_ring.readable_len() > 0 || recv_outcome.fin_reached {
        deliver_ready(conn);
    }

    if recv_outcome.fin_reached {
        match conn.state {
            TcpState::Established => conn.state = TcpState::CloseWait,
            TcpState::FinWait1 => conn.state = TcpState::Closing,
            TcpState::FinWait2 => {
                conn.state = TcpState::TimeWait;
                if let Some(old) = conn.timewait_timer.take() {
                    wheel.cancel(old);
                }
                conn.timewait_timer =
                    Some(wheel.schedule(now_ms + TIME_WAIT_MS, conn.conn_id, TimerKind::TimeWait));
            }
            _ => {}
        }
    }

    if recv_outcome.ack_needed {
        conn.emit_ack(out_batch);
    }
}

fn flush_conn_tx(
    conn: &mut TcpConn,
    now_ms: u64,
    wheel: &mut TimerWheel,
    out_batch: &mut Vec<Bytes>,
) {
    if !matches!(conn.state, TcpState::Established | TcpState::CloseWait) {
        return;
    }

    // Pull pending writes from stream IO buffer into SendRing
    let shutdown_req = {
        let mut io = conn.shared.io.lock();
        let space = conn.send_ring.available_space();
        if space > 0 && !io.write_buf.is_empty() {
            let take = space.min(io.write_buf.len());
            let mut tmp = Vec::with_capacity(take);
            for _ in 0..take {
                tmp.push(io.write_buf.pop_front().unwrap());
            }
            conn.send_ring.push_data(&tmp);
            if let Some(w) = io.write_waker.take() {
                w.wake();
            }
        }
        io.write_shutdown && io.write_buf.is_empty()
    };

    if conn.snd_wnd == 0 && conn.send_ring.unsent_len() > 0 {
        if conn.persist_timer.is_none() {
            conn.persist_timer = Some(wheel.schedule(
                now_ms + conn.persist_backoff_ms,
                conn.conn_id,
                TimerKind::ZeroWindowPersist,
            ));
        }
        return;
    }

    let rto_ms = conn.bbr.rto().as_millis() as u64;
    let cwnd = conn.bbr.cwnd_bytes;

    while conn.send_ring.unsent_len() > 0 {
        let inflight = conn.send_ring.in_flight_bytes();
        let wnd_limit = cwnd.min(conn.snd_wnd);
        if inflight >= wnd_limit {
            break;
        }
        let max_seg = (wnd_limit - inflight).min(conn.mss);
        if let Some(wait_until) = conn.bbr.check_and_consume_pacing(max_seg, now_ms) {
            if conn.pacing_timer.is_none() {
                conn.pacing_timer = Some(wheel.schedule(
                    wait_until.max(now_ms + 1),
                    conn.conn_id,
                    TimerKind::Pacing,
                ));
            }
            break;
        }
        let Some((seq, data)) = conn.send_ring.take_new_segment(max_seg, now_ms) else {
            break;
        };
        conn.emit_segment(
            seq,
            conn.recv_ring.rcv_nxt,
            TCP_ACK | TCP_PSH,
            TcpOptions::default(),
            &data,
            out_batch,
        );
        if conn.rto_timer.is_none() {
            conn.rto_timer =
                Some(wheel.schedule(now_ms + rto_ms, conn.conn_id, TimerKind::Retransmit));
        }
        if out_batch.len() >= TX_BATCH_LIMIT {
            break;
        }
    }

    if shutdown_req && conn.send_ring.is_drained() && conn.fin_seq.is_none() {
        let fin_seq = conn.send_ring.nxt;
        conn.send_ring.nxt = conn.send_ring.nxt.wrapping_add(1);
        conn.fin_seq = Some(fin_seq);
        conn.emit_segment(
            fin_seq,
            conn.recv_ring.rcv_nxt,
            TCP_FIN | TCP_ACK,
            TcpOptions::default(),
            &[],
            out_batch,
        );
        conn.state = match conn.state {
            TcpState::Established => TcpState::FinWait1,
            TcpState::CloseWait => TcpState::LastAck,
            other => other,
        };
        if conn.rto_timer.is_none() {
            conn.rto_timer =
                Some(wheel.schedule(now_ms + rto_ms, conn.conn_id, TimerKind::Retransmit));
        }
    }
}
