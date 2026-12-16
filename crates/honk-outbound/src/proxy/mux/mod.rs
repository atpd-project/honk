//! Generic sing-mux outbound engine supporting `h2mux`, `smux`, and `yamux`
//! over any reliable stream carrier (Shadowsocks, Trojan, VMess).

mod frame;
pub(crate) mod padding;

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::{Buf, Bytes, BytesMut};
use futures_util::FutureExt;
use h2::client::{ResponseFuture, SendRequest};
use honk_config::node::{MultiplexOptions, MultiplexProtocol, Node};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;
use tokio::time::Instant;

use self::frame::{FrameMuxCore, FrameProto, FrameRecvCredit, FrameSendHalf};
use self::padding::{H2MUX_BACKEND, PaddingStream, SMUX_BACKEND, YAMUX_BACKEND, mux_preface};
use crate::proxy::uot::{AddrDecoder, AddrFraming};
use crate::proxy::{
    AsyncReadWrite, FramePoison, MultiTargetTransport, MuxSession, PacketTransport,
    PreparedUdpTransport, ProxyStream,
};
use crate::runtime::NodeRuntime;
use crate::session::{
    IdleClock, ManagedSession, OpenError, SessionPermit, SessionPool, SessionPoolConfig,
    SessionState,
};

pub(crate) const MUX_MAGIC_ADDRESS: &str = "sp.mux.sing-box.arpa";
pub(crate) const MUX_MAGIC_PORT: u16 = 444;
pub(crate) const BRUTAL_EXCHANGE_DOMAIN: &str = "_BrutalBwExchange";
#[cfg(target_os = "linux")]
const TCP_BRUTAL_PARAMS: libc::c_int = 23301;
const DEFAULT_MAX_SESSIONS: usize = 2;
const DEFAULT_MAX_STREAMS: usize = 128;
const MAX_ERROR_MESSAGE: usize = 64 * 1024;
const H2_STREAM_RECV_WINDOW: u32 = 2 * 1024 * 1024;
const MAX_RESPONSE_FRAME: usize =
    1 + crate::proxy::uot::MAX_ADDR_LEN + 2 + crate::proxy::uot::MAX_PACKET_SIZE;
const H2_CONNECTION_RECV_WINDOW: u32 = (MAX_RESPONSE_FRAME * DEFAULT_MAX_STREAMS) as u32;
const FLAG_UDP: u16 = 1;
const FLAG_ADDR: u16 = 2;

pub(crate) fn physical_target() -> (SocketAddr, &'static str) {
    (
        SocketAddr::from(([0, 0, 0, 0], MUX_MAGIC_PORT)),
        MUX_MAGIC_ADDRESS,
    )
}

pub(super) type CarrierFailure = Arc<std::sync::OnceLock<crate::SharedError>>;

fn h2_io(carrier: &CarrierFailure, error: h2::Error) -> io::Error {
    if error.is_io() {
        let failure = carrier.get_or_init(|| {
            crate::SharedError::fanout(crate::proxy::NodeFailure(error.into()).into())
        });
        return io::Error::new(io::ErrorKind::ConnectionReset, failure.clone());
    }
    if error.is_go_away() {
        return io::Error::new(
            io::ErrorKind::ConnectionReset,
            crate::proxy::NodeFailure(error.into()),
        );
    }
    io::Error::new(io::ErrorKind::ConnectionReset, error)
}

fn h2_clean_eof(error: &h2::Error) -> bool {
    error.is_remote() && error.is_reset() && error.reason() == Some(h2::Reason::NO_ERROR)
}

fn stream_request(
    flags: u16,
    target: SocketAddr,
    target_domain: Option<&str>,
) -> io::Result<Bytes> {
    let address = crate::proxy::addr::encode_address(target, target_domain)?;
    let mut request = BytesMut::with_capacity(2 + address.len());
    request.extend_from_slice(&flags.to_be_bytes());
    request.extend_from_slice(&address);
    Ok(request.freeze())
}

enum CarrierKind {
    H2(Mutex<SendRequest<Bytes>>),
    Framed(Arc<FrameMuxCore>),
}

pub(crate) struct StreamMuxSession {
    state: AtomicU8,
    created_at: Instant,
    idle: IdleClock,
    max_streams: usize,
    capacity: Arc<tokio::sync::Semaphore>,
    capacity_notify: std::sync::OnceLock<Arc<tokio::sync::Notify>>,
    carrier: CarrierKind,
    driver: Mutex<Option<tokio::task::AbortHandle>>,
    failure: CarrierFailure,
}

impl std::fmt::Debug for StreamMuxSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamMuxSession")
            .field("state", &self.state())
            .field("active_streams", &self.active_streams())
            .finish_non_exhaustive()
    }
}

impl StreamMuxSession {
    fn h2_sender(&self) -> anyhow::Result<SendRequest<Bytes>> {
        if self.state() != SessionState::Active {
            anyhow::bail!("mux carrier is closed");
        }
        match &self.carrier {
            CarrierKind::H2(sender) => Ok(sender.lock().clone()),
            CarrierKind::Framed(_) => anyhow::bail!("expected H2MUX carrier"),
        }
    }

    fn driver_finished(&self) {
        self.state
            .store(SessionState::Closed as u8, Ordering::Release);
        self.capacity.close();
        if let Some(notify) = self.capacity_notify.get() {
            notify.notify_waiters();
        }
    }
}

impl Drop for StreamMuxSession {
    fn drop(&mut self) {
        if let Some(driver) = self.driver.get_mut().take() {
            driver.abort();
        }
        if let CarrierKind::Framed(core) = &self.carrier {
            core.abort_tasks();
        }
    }
}

impl ManagedSession for StreamMuxSession {
    fn active_streams(&self) -> usize {
        self.max_streams - self.capacity.available_permits()
    }

    fn is_closed(&self) -> bool {
        self.state() == SessionState::Closed
    }

    fn close(&self) {
        if self
            .state
            .swap(SessionState::Closed as u8, Ordering::AcqRel)
            != SessionState::Closed as u8
        {
            self.capacity.close();
            if let Some(driver) = self.driver.lock().take() {
                driver.abort();
            }
            if let CarrierKind::Framed(core) = &self.carrier {
                core.abort_tasks();
            }
            if let Some(notify) = self.capacity_notify.get() {
                notify.notify_waiters();
            }
        }
    }

    fn bind_capacity_notify(&self, notify: Arc<tokio::sync::Notify>) {
        if let Err(notify) = self.capacity_notify.set(notify) {
            assert!(Arc::ptr_eq(self.capacity_notify.get().unwrap(), &notify));
        }
    }

    fn state(&self) -> SessionState {
        match self.state.load(Ordering::Acquire) {
            value if value == SessionState::Active as u8 => SessionState::Active,
            value if value == SessionState::Draining as u8 => SessionState::Draining,
            _ => SessionState::Closed,
        }
    }

    fn created_at(&self) -> Instant {
        self.created_at
    }

    fn begin_drain(&self) {
        if self
            .state
            .compare_exchange(
                SessionState::Active as u8,
                SessionState::Draining as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            if let Some(notify) = self.capacity_notify.get() {
                notify.notify_waiters();
            }
            if self.active_streams() == 0 {
                self.close();
            }
        }
    }

    fn permit_released(&self) {
        let active = self.active_streams();
        self.idle.stream_released(active);
        if self.state() == SessionState::Draining && active == 0 {
            self.close();
        }
    }

    fn idle_since(&self) -> Option<Instant> {
        self.idle.idle_since()
    }

    fn try_reserve(self: &Arc<Self>) -> Option<SessionPermit<Self>> {
        if self.state() != SessionState::Active {
            return None;
        }
        let permit = Arc::clone(&self.capacity).try_acquire_owned().ok()?;
        self.idle.stream_opened();
        let permit = SessionPermit::new(Arc::clone(self), permit);
        if self.state() != SessionState::Active {
            drop(permit);
            return None;
        }
        Some(permit)
    }
}

pub(crate) async fn connect(
    mut stream: Box<dyn AsyncReadWrite>,
    options: &MultiplexOptions,
) -> anyhow::Result<Arc<StreamMuxSession>> {
    let max_streams = if options.max_streams > 0 {
        options.max_streams as usize
    } else {
        DEFAULT_MAX_STREAMS
    };
    let backend = match options.protocol {
        MultiplexProtocol::Smux => SMUX_BACKEND,
        MultiplexProtocol::Yamux => YAMUX_BACKEND,
        MultiplexProtocol::H2Mux => H2MUX_BACKEND,
    };
    stream
        .write_all(&mux_preface(backend, options.padding))
        .await?;
    stream.flush().await?;
    let padded = Box::new(PaddingStream::new(stream, options.padding));
    match options.protocol {
        MultiplexProtocol::H2Mux => {
            let mut builder = h2::client::Builder::new();
            builder.enable_push(false);
            builder
                .initial_window_size(H2_STREAM_RECV_WINDOW)
                .initial_connection_window_size(H2_CONNECTION_RECV_WINDOW);
            let (sender, connection) = builder.handshake(padded).await?;
            let session = Arc::new(StreamMuxSession {
                state: AtomicU8::new(SessionState::Active as u8),
                created_at: Instant::now(),
                idle: IdleClock::new(),
                max_streams,
                capacity: Arc::new(tokio::sync::Semaphore::new(max_streams)),
                capacity_notify: std::sync::OnceLock::new(),
                carrier: CarrierKind::H2(Mutex::new(sender)),
                driver: Mutex::new(None),
                failure: CarrierFailure::default(),
            });
            let weak = Arc::downgrade(&session);
            let driver = crate::runtime::spawn_owned(async move {
                let _ = connection.await;
                if let Some(session) = weak.upgrade() {
                    session.driver_finished();
                }
            });
            *session.driver.lock() = driver;
            if options.brutal.enabled
                && let Err(err) = brutal_exchange(&session, options.brutal.receive_bps()).await
            {
                session.close();
                return Err(err);
            }
            Ok(session)
        }
        MultiplexProtocol::Smux | MultiplexProtocol::Yamux => {
            let proto = if options.protocol == MultiplexProtocol::Smux {
                FrameProto::Smux
            } else {
                FrameProto::Yamux
            };
            let failure = CarrierFailure::default();
            let weak_cell =
                Arc::new(std::sync::OnceLock::<std::sync::Weak<StreamMuxSession>>::new());
            let weak_for_drain = Arc::clone(&weak_cell);
            let weak_for_close = Arc::clone(&weak_cell);
            let core = FrameMuxCore::spawn(
                proto,
                padded,
                Arc::clone(&failure),
                move || {
                    if let Some(session) = weak_for_drain.get().and_then(|w| w.upgrade()) {
                        session.begin_drain();
                    }
                },
                move || {
                    if let Some(session) = weak_for_close.get().and_then(|w| w.upgrade()) {
                        session.driver_finished();
                    }
                },
            );
            let session = Arc::new(StreamMuxSession {
                state: AtomicU8::new(SessionState::Active as u8),
                created_at: Instant::now(),
                idle: IdleClock::new(),
                max_streams,
                capacity: Arc::new(tokio::sync::Semaphore::new(max_streams)),
                capacity_notify: std::sync::OnceLock::new(),
                carrier: CarrierKind::Framed(core),
                driver: Mutex::new(None),
                failure,
            });
            let _ = weak_cell.set(Arc::downgrade(&session));
            if options.brutal.enabled
                && let Err(err) = brutal_exchange(&session, options.brutal.receive_bps()).await
            {
                session.close();
                return Err(err);
            }
            Ok(session)
        }
    }
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct TcpBrutalParams {
    rate: u64,
    cwnd_gain: u32,
}

#[cfg(target_os = "linux")]
#[allow(dead_code)]
pub(crate) fn apply_tcp_brutal_fd(fd: std::os::unix::io::RawFd, send_bps: u64) -> io::Result<()> {
    let algo = b"brutal";
    // SAFETY: valid fd and static null-terminated/byte slice length for TCP_CONGESTION.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_CONGESTION,
            algo.as_ptr().cast(),
            algo.len() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let params = TcpBrutalParams {
        rate: send_bps,
        cwnd_gain: 20,
    };
    // SAFETY: `params` is `#[repr(C)]` matching Linux kernel `tcp_brutal_params`.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            TCP_BRUTAL_PARAMS,
            (&raw const params).cast(),
            std::mem::size_of::<TcpBrutalParams>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

async fn read_uvarint(stream: &mut MuxStream) -> io::Result<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    loop {
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).await?;
        val |= u64::from(byte[0] & 0x7f) << shift;
        if byte[0] & 0x80 == 0 {
            return Ok(val);
        }
        shift += 7;
        if shift >= 63 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid brutal varint",
            ));
        }
    }
}

async fn brutal_exchange(
    session: &Arc<StreamMuxSession>,
    client_receive_bps: u64,
) -> anyhow::Result<u64> {
    let permit = session
        .try_reserve()
        .ok_or_else(|| anyhow::anyhow!("brutal exchange: mux session unavailable"))?;
    let mut stream = session
        .clone()
        .open_stream(
            permit,
            SocketAddr::from(([0, 0, 0, 0], 0)),
            Some(BRUTAL_EXCHANGE_DOMAIN),
        )
        .await
        .map_err(|e| anyhow::anyhow!("brutal exchange open stream: {e:?}"))?;
    stream.write_all(&client_receive_bps.to_be_bytes()).await?;
    stream.flush().await?;
    let mut ok = [0u8; 1];
    stream.read_exact(&mut ok).await?;
    if ok[0] != 0 {
        let mut bps_buf = [0u8; 8];
        stream.read_exact(&mut bps_buf).await?;
        let _ = stream.shutdown().await;
        Ok(u64::from_be_bytes(bps_buf))
    } else {
        let len = read_uvarint(&mut stream).await? as usize;
        if len > MAX_ERROR_MESSAGE {
            anyhow::bail!("brutal exchange: remote error message too long");
        }
        let mut msg = vec![0u8; len];
        stream.read_exact(&mut msg).await?;
        let text = String::from_utf8_lossy(&msg);
        anyhow::bail!("brutal exchange: remote error: {text}");
    }
}

enum MuxSendHalf {
    H2 {
        inner: h2::SendStream<Bytes>,
        closed: bool,
        carrier: CarrierFailure,
    },
    Framed(FrameSendHalf),
}

impl MuxSendHalf {
    async fn send_owned(&mut self, mut data: Bytes) -> io::Result<()> {
        match self {
            Self::H2 { inner, carrier, .. } => {
                while !data.is_empty() {
                    inner.reserve_capacity(data.len());
                    let cap = loop {
                        let cap = std::future::poll_fn(|cx| inner.poll_capacity(cx))
                            .await
                            .ok_or_else(|| {
                                io::Error::new(io::ErrorKind::BrokenPipe, "H2MUX stream closed")
                            })?
                            .map_err(|e| h2_io(carrier, e))?;
                        if cap != 0 {
                            break cap;
                        }
                        inner.reserve_capacity(data.len());
                    };
                    inner
                        .send_data(data.split_to(cap.min(data.len())), false)
                        .map_err(|e| h2_io(carrier, e))?;
                }
                Ok(())
            }
            Self::Framed(send) => send.send_all(data).await,
        }
    }

    fn poll_write(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        match self {
            Self::H2 {
                inner,
                closed,
                carrier,
            } => {
                if *closed {
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
                if data.is_empty() {
                    return Poll::Ready(Ok(0));
                }
                inner.reserve_capacity(data.len());
                match inner.poll_capacity(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(None) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                    Poll::Ready(Some(Err(e))) => Poll::Ready(Err(h2_io(carrier, e))),
                    Poll::Ready(Some(Ok(0))) => Poll::Pending,
                    Poll::Ready(Some(Ok(cap))) => {
                        let n = cap.min(data.len());
                        inner
                            .send_data(Bytes::copy_from_slice(&data[..n]), false)
                            .map_err(|e| h2_io(carrier, e))?;
                        Poll::Ready(Ok(n))
                    }
                }
            }
            Self::Framed(send) => match send.try_write(cx, data) {
                Some(res) => Poll::Ready(res),
                None => Poll::Pending,
            },
        }
    }

    fn finish(&mut self) -> io::Result<()> {
        match self {
            Self::H2 {
                inner,
                closed,
                carrier,
            } => {
                if !*closed {
                    inner
                        .send_data(Bytes::new(), true)
                        .map_err(|e| h2_io(carrier, e))?;
                    *closed = true;
                }
                Ok(())
            }
            Self::Framed(send) => {
                send.finish();
                Ok(())
            }
        }
    }
}

impl Drop for MuxSendHalf {
    fn drop(&mut self) {
        if let Self::H2 { inner, closed, .. } = self
            && !*closed
        {
            inner.send_reset(h2::Reason::CANCEL);
        }
    }
}

enum RecvTransport {
    H2 {
        response: Option<Pin<Box<ResponseFuture>>>,
        recv: Option<h2::RecvStream>,
        carrier: CarrierFailure,
    },
    Framed {
        rx: mpsc::Receiver<io::Result<Bytes>>,
        credit: FrameRecvCredit,
    },
}

struct MuxResponse {
    transport: RecvTransport,
    current: Bytes,
    status_ready: bool,
    error_len: Option<(u64, u32)>,
    error_remaining: Option<usize>,
    error_message: Vec<u8>,
    failed: Option<crate::SharedError>,
    observer: Option<crate::runtime::flow_observation::FlowObserver>,
}

impl MuxResponse {
    fn new_h2(response: ResponseFuture, carrier: CarrierFailure) -> Self {
        Self {
            transport: RecvTransport::H2 {
                response: Some(Box::pin(response)),
                recv: None,
                carrier,
            },
            current: Bytes::new(),
            status_ready: false,
            error_len: None,
            error_remaining: None,
            error_message: Vec::new(),
            failed: None,
            observer: crate::runtime::flow_observation::current(),
        }
    }

    fn new_framed(rx: mpsc::Receiver<io::Result<Bytes>>, credit: FrameRecvCredit) -> Self {
        Self {
            transport: RecvTransport::Framed { rx, credit },
            current: Bytes::new(),
            status_ready: false,
            error_len: None,
            error_remaining: None,
            error_message: Vec::new(),
            failed: None,
            observer: crate::runtime::flow_observation::current(),
        }
    }

    fn error(&mut self, kind: io::ErrorKind, message: impl Into<String>) -> io::Error {
        let error = crate::SharedError::new(
            crate::proxy::NodeFailure(anyhow::Error::msg(message.into())).into(),
        );
        self.failed = Some(error.clone());
        io::Error::new(kind, error)
    }

    fn target_error(&mut self, message: impl Into<String>) -> io::Error {
        let error = crate::SharedError::new(
            crate::proxy::TargetFailure(anyhow::Error::msg(message.into())).into(),
        );
        self.failed = Some(error.clone());
        io::Error::new(io::ErrorKind::ConnectionRefused, error)
    }

    fn release(&mut self, size: usize) -> io::Result<()> {
        Self::release_transport(&mut self.transport, size)
    }

    fn release_transport(transport: &mut RecvTransport, size: usize) -> io::Result<()> {
        match transport {
            RecvTransport::H2 { recv, carrier, .. } => recv
                .as_mut()
                .expect("response body exists before data")
                .flow_control()
                .release_capacity(size)
                .map_err(|e| h2_io(carrier, e)),
            RecvTransport::Framed { credit, .. } => {
                credit.release(size);
                Ok(())
            }
        }
    }

    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        if !self.current.is_empty() {
            return Poll::Ready(Ok(true));
        }
        match &mut self.transport {
            RecvTransport::H2 { recv, carrier, .. } => {
                match recv
                    .as_mut()
                    .expect("response body initialized")
                    .poll_data(cx)
                {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Some(Err(e))) if self.status_ready && h2_clean_eof(&e) => {
                        Poll::Ready(Ok(false))
                    }
                    Poll::Ready(Some(Err(e))) => Poll::Ready(Err(h2_io(carrier, e))),
                    Poll::Ready(Some(Ok(data))) if data.is_empty() => {
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                    Poll::Ready(Some(Ok(data))) => {
                        self.current = data;
                        Poll::Ready(Ok(true))
                    }
                    Poll::Ready(None) => Poll::Ready(Ok(false)),
                }
            }
            RecvTransport::Framed { rx, .. } => match rx.poll_recv(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(None) => Poll::Ready(Ok(false)),
                Poll::Ready(Some(Err(e))) => Poll::Ready(Err(e)),
                Poll::Ready(Some(Ok(data))) if data.is_empty() => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                Poll::Ready(Some(Ok(data))) => {
                    self.current = data;
                    Poll::Ready(Ok(true))
                }
            },
        }
    }

    fn poll_status(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(message) = self.failed.as_ref() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                message.clone(),
            )));
        }
        if self.status_ready {
            return Poll::Ready(Ok(()));
        }
        if let RecvTransport::H2 {
            response,
            recv,
            carrier,
        } = &mut self.transport
            && recv.is_none()
        {
            let fut = response.as_mut().expect("response future exists");
            let resp = match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(h2_io(carrier, e))),
                Poll::Ready(Ok(r)) => r,
            };
            if resp.status() != http::StatusCode::OK {
                let status = resp.status();
                return Poll::Ready(Err(self.error(
                    io::ErrorKind::ConnectionRefused,
                    format!("H2MUX CONNECT returned {status}"),
                )));
            }
            *recv = Some(resp.into_body());
            *response = None;
        }

        loop {
            match self.poll_fill(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(false)) => {
                    let message = if self.error_len.is_some() || self.error_remaining.is_some() {
                        "truncated mux status error"
                    } else {
                        "mux stream closed before status"
                    };
                    return Poll::Ready(Err(self.error(io::ErrorKind::UnexpectedEof, message)));
                }
                Poll::Ready(Ok(true)) => {}
            }

            if let Some(remaining) = self.error_remaining.as_mut() {
                let copy = self.current.len().min(*remaining);
                self.error_message.extend_from_slice(&self.current[..copy]);
                self.current.advance(copy);
                *remaining -= copy;
                let done = *remaining == 0;
                Self::release_transport(&mut self.transport, copy)?;
                if done {
                    let text = String::from_utf8_lossy(&self.error_message).into_owned();
                    return Poll::Ready(Err(self.target_error(format!("mux peer error: {text}"))));
                }
                continue;
            }

            if let Some((mut len, mut shift)) = self.error_len.take() {
                while let Some(&byte) = self.current.first() {
                    self.current.advance(1);
                    Self::release_transport(&mut self.transport, 1)?;
                    len |= u64::from(byte & 0x7f) << shift;
                    if byte & 0x80 == 0 {
                        if len > MAX_ERROR_MESSAGE as u64 {
                            return Poll::Ready(Err(self
                                .error(io::ErrorKind::InvalidData, "mux error message too long")));
                        }
                        if len == 0 {
                            return Poll::Ready(Err(self.target_error("mux peer refused")));
                        }
                        self.error_remaining = Some(len as usize);
                        break;
                    }
                    shift += 7;
                    if shift >= 63 {
                        return Poll::Ready(Err(
                            self.error(io::ErrorKind::InvalidData, "mux error length invalid")
                        ));
                    }
                }
                if self.error_remaining.is_none() {
                    self.error_len = Some((len, shift));
                }
                continue;
            }

            let status = self.current[0];
            self.current.advance(1);
            self.release(1)?;
            match status {
                0 => {
                    self.status_ready = true;
                    if let Some(observer) = self.observer.take() {
                        observer.milestone_once(
                            crate::runtime::flow_observation::Milestone::TargetConfirmed,
                        );
                    }
                    return Poll::Ready(Ok(()));
                }
                1 => self.error_len = Some((0, 0)),
                other => {
                    return Poll::Ready(Err(self.error(
                        io::ErrorKind::InvalidData,
                        format!("unknown mux status {other}"),
                    )));
                }
            }
        }
    }

    fn poll_read_stream(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        match self.poll_status(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        match self.poll_fill(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(false)) => Poll::Ready(Ok(())),
            Poll::Ready(Ok(true)) => {
                let count = self.current.len().min(output.remaining());
                output.put_slice(&self.current[..count]);
                self.current.advance(count);
                self.release(count)?;
                Poll::Ready(Ok(()))
            }
        }
    }

    fn poll_take_chunk(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<Bytes>>> {
        match self.poll_status(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        match self.poll_fill(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(false)) => Poll::Ready(Ok(None)),
            Poll::Ready(Ok(true)) => Poll::Ready(Ok(Some(std::mem::take(&mut self.current)))),
        }
    }
}

pub(crate) struct MuxStream {
    send: MuxSendHalf,
    response: MuxResponse,
    _permit: SessionPermit<StreamMuxSession>,
}

impl std::fmt::Debug for MuxStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MuxStream").finish_non_exhaustive()
    }
}

impl AsyncRead for MuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.response.poll_read_stream(cx, buf)
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.send.poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.send.finish())
    }
}

struct MuxUdpWriter {
    send: MuxSendHalf,
    setup: Option<Bytes>,
}

struct MuxUdpReader {
    response: MuxResponse,
    decoder: AddrDecoder,
}

pub(crate) struct MuxUdpTransport {
    writer: tokio::sync::Mutex<MuxUdpWriter>,
    poison: FramePoison,
    reader: tokio::sync::Mutex<MuxUdpReader>,
    target: SocketAddr,
    target_domain: Option<Box<str>>,
    _permit: SessionPermit<StreamMuxSession>,
}

impl std::fmt::Debug for MuxUdpTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MuxUdpTransport")
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

impl MuxUdpTransport {
    async fn send_inner(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        data: &[u8],
        confirmed: bool,
        admitted: Option<&AtomicBool>,
    ) -> io::Result<()> {
        let mut writer = self.writer.lock().await;
        let setup = writer.setup.as_deref().unwrap_or(&[]);
        let frame = AddrFraming::SOCKS5.encode(
            setup,
            target,
            domain,
            data,
            crate::proxy::uot::MAX_PACKET_SIZE,
        )?;
        let sent = writer.setup.is_none();
        let guard = self.poison.begin(admitted)?;
        writer.send.send_owned(frame).await?;
        guard.complete();
        writer.setup = None;
        if !sent && confirmed {
            crate::runtime::flow_observation::milestone(
                crate::runtime::flow_observation::Milestone::TargetRequestSent,
            );
        }
        Ok(())
    }
}

#[async_trait]
impl PacketTransport for MuxUdpTransport {
    fn relay_addr(&self) -> SocketAddr {
        self.target
    }

    fn allows_full_cone_replies(&self) -> bool {
        true
    }

    async fn send_packet(&self, data: &[u8]) -> io::Result<()> {
        self.send_inner(
            self.target,
            self.target_domain.as_deref(),
            data,
            false,
            None,
        )
        .await
    }

    async fn send_packet_confirmed(&self, data: &[u8]) -> io::Result<()> {
        self.send_inner(self.target, self.target_domain.as_deref(), data, true, None)
            .await
    }

    async fn recv_packet(&self, output: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut reader = self.reader.lock().await;
        loop {
            if let Some(frame) =
                reader
                    .decoder
                    .next_packet(output, self.target, self.target_domain.as_deref())?
            {
                reader.response.release(frame.wire_len)?;
                if let Some(packet) = frame.packet {
                    return Ok(packet);
                }
                continue;
            }
            let chunk = std::future::poll_fn(|cx| reader.response.poll_take_chunk(cx))
                .await?
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "mux UDP closed"))?;
            reader.decoder.push(&chunk)?;
        }
    }
}

#[async_trait]
impl MultiTargetTransport for MuxUdpTransport {
    async fn send_to(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        data: &[u8],
        confirmed: bool,
        admitted: Option<&AtomicBool>,
    ) -> io::Result<()> {
        let domain = crate::proxy::addr::dialed_name(self.target_domain.as_deref(), domain);
        self.send_inner(target, domain, data, confirmed, admitted)
            .await
    }

    fn frame_stream_torn(&self) -> bool {
        self.poison.is_set()
    }
}

struct OpenedMux {
    send: MuxSendHalf,
    response: MuxResponse,
    permit: SessionPermit<StreamMuxSession>,
}

async fn open_mux_stream(
    session: Arc<StreamMuxSession>,
    permit: SessionPermit<StreamMuxSession>,
) -> Result<OpenedMux, OpenError> {
    match &session.carrier {
        CarrierKind::H2(_) => {
            let sender = session.h2_sender().map_err(OpenError::Draining)?;
            let mut sender = sender
                .ready()
                .await
                .map_err(|e| OpenError::Draining(anyhow::Error::new(e)))?;
            let request = http::Request::builder()
                .method(http::Method::CONNECT)
                .uri("https://localhost")
                .body(())
                .map_err(|e| OpenError::Refused(anyhow::Error::new(e)))?;
            let (resp, send) = sender
                .send_request(request, false)
                .map_err(|e| OpenError::Draining(anyhow::Error::new(e)))?;
            Ok(OpenedMux {
                send: MuxSendHalf::H2 {
                    inner: send,
                    closed: false,
                    carrier: Arc::clone(&session.failure),
                },
                response: MuxResponse::new_h2(resp, Arc::clone(&session.failure)),
                permit,
            })
        }
        CarrierKind::Framed(core) => {
            if session.state() != SessionState::Active {
                return Err(OpenError::Draining(anyhow::anyhow!("mux session closed")));
            }
            let (send, rx, credit) = core
                .open_stream()
                .map_err(|e| OpenError::Draining(anyhow::Error::new(e)))?;
            Ok(OpenedMux {
                send: MuxSendHalf::Framed(send),
                response: MuxResponse::new_framed(rx, credit),
                permit,
            })
        }
    }
}

#[allow(clippy::manual_async_fn)]
impl MuxSession for StreamMuxSession {
    type Stream = MuxStream;
    type Packet = MuxUdpTransport;

    #[cfg(any(feature = "rprx", test))]
    fn check_ready(self: Arc<Self>) -> impl Future<Output = Result<(), OpenError>> + Send {
        async move {
            match &self.carrier {
                CarrierKind::H2(_) => {
                    let sender = self.h2_sender().map_err(OpenError::Draining)?;
                    sender
                        .ready()
                        .await
                        .map(|_| ())
                        .map_err(|e| OpenError::Draining(anyhow::Error::new(e)))
                }
                CarrierKind::Framed(_) => {
                    if self.state() == SessionState::Active {
                        Ok(())
                    } else {
                        Err(OpenError::Draining(anyhow::anyhow!("mux session closed")))
                    }
                }
            }
        }
    }

    fn open_stream(
        self: Arc<Self>,
        permit: SessionPermit<Self>,
        target: SocketAddr,
        target_domain: Option<&str>,
    ) -> impl Future<Output = Result<Self::Stream, OpenError>> + Send {
        async move {
            let request = stream_request(0, target, target_domain)
                .map_err(|e| OpenError::Refused(anyhow::Error::new(e)))?;
            let mut opened = open_mux_stream(self, permit).await?;
            opened
                .send
                .send_owned(request)
                .await
                .map_err(|e| OpenError::Draining(anyhow::Error::new(e)))?;
            crate::runtime::flow_observation::milestone(
                crate::runtime::flow_observation::Milestone::TargetRequestSent,
            );
            Ok(MuxStream {
                send: opened.send,
                response: opened.response,
                _permit: opened.permit,
            })
        }
    }

    fn open_packet(
        self: Arc<Self>,
        permit: SessionPermit<Self>,
        target: SocketAddr,
        target_domain: Option<&str>,
    ) -> impl Future<Output = Result<Arc<Self::Packet>, OpenError>> + Send {
        async move {
            let setup = stream_request(FLAG_UDP | FLAG_ADDR, target, target_domain)
                .map_err(|e| OpenError::Refused(anyhow::Error::new(e)))?;
            let opened = open_mux_stream(self, permit).await?;
            Ok(Arc::new(MuxUdpTransport {
                writer: tokio::sync::Mutex::new(MuxUdpWriter {
                    send: opened.send,
                    setup: Some(setup),
                }),
                poison: FramePoison::default(),
                reader: tokio::sync::Mutex::new(MuxUdpReader {
                    response: opened.response,
                    decoder: AddrDecoder::new(AddrFraming::SOCKS5),
                }),
                target,
                target_domain: target_domain.map(Box::from),
                _permit: opened.permit,
            }))
        }
    }
}

#[derive(Debug)]
pub(crate) struct MuxRuntime {
    options: MultiplexOptions,
    pub(crate) pool: Arc<SessionPool<StreamMuxSession>>,
}

impl MuxRuntime {
    pub(crate) fn new(options: &MultiplexOptions) -> Self {
        let max_sessions = if options.max_connections > 0 {
            options.max_connections as usize
        } else {
            DEFAULT_MAX_SESSIONS
        };
        let max_streams_per_session = if options.max_streams > 0 {
            options.max_streams as usize
        } else {
            DEFAULT_MAX_STREAMS
        };
        let config = SessionPoolConfig {
            max_sessions,
            max_streams_per_session,
            spread_sessions: options.min_streams > 0,
            max_session_age: None,
            ..SessionPoolConfig::default()
        };
        Self {
            options: options.clone(),
            pool: Arc::new(SessionPool::new(config)),
        }
    }

    pub(crate) fn set_dial_admission(&self, admission: crate::runtime::CapturedDialAdmission) {
        self.pool.set_dial_admission(admission);
    }

    pub(crate) fn retire(&self) {
        self.pool.retire();
    }

    pub(crate) fn shutdown(&self) {
        self.pool.shutdown();
    }

    pub(crate) fn set_warm_retained(&self, retained: bool) {
        self.pool.set_warm_retained(retained);
    }

    pub(crate) fn reap_unretained_idle(&self) -> usize {
        self.pool.reap_unretained_idle()
    }

    pub(crate) fn live_session_count(&self) -> usize {
        self.pool.live_session_count()
    }

    pub(crate) fn has_usable_session(&self) -> bool {
        self.pool.has_usable_session()
    }

    pub(crate) async fn dial_tcp<F, Fut>(
        &self,
        runtime: &Arc<NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
        open_physical: F,
    ) -> anyhow::Result<ProxyStream>
    where
        F: FnOnce(Arc<NodeRuntime>, Duration) -> Fut + Clone + Send + 'static,
        Fut: Future<Output = anyhow::Result<Box<dyn AsyncReadWrite>>> + Send + 'static,
    {
        let rt = Arc::clone(runtime);
        let options = self.options.clone();
        let target_domain_owned = target_domain.map(str::to_owned);
        let stream = self
            .pool
            .open_with(
                move || async move {
                    let physical = open_physical(rt, connect_timeout).await?;
                    connect(physical, &options).await
                },
                move |session, permit| {
                    let domain = target_domain_owned.clone();
                    async move { session.open_stream(permit, target, domain.as_deref()).await }
                },
            )
            .await?;
        Ok(ProxyStream {
            stream: Box::new(stream),
            target_addr: target,
            target_domain: target_domain.map(|s| s.to_string()),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn prepare_udp<T, F, Fut>(
        &self,
        runtime: &Arc<NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
        speculative: bool,
        project: fn(Arc<MuxUdpTransport>) -> Arc<T>,
        open_physical: F,
    ) -> anyhow::Result<PreparedUdpTransport<T>>
    where
        T: ?Sized + Send + Sync + 'static,
        F: FnOnce(Arc<NodeRuntime>, Duration) -> Fut + Clone + Send + 'static,
        Fut: Future<Output = anyhow::Result<Box<dyn AsyncReadWrite>>> + Send + 'static,
    {
        if !speculative {
            let rt = Arc::clone(runtime);
            let options = self.options.clone();
            let target_domain_owned = target_domain.map(str::to_owned);
            let transport = self
                .pool
                .open_with(
                    move || async move {
                        let physical = open_physical(rt, connect_timeout).await?;
                        connect(physical, &options).await
                    },
                    move |session, permit| {
                        let domain = target_domain_owned.clone();
                        async move { session.open_packet(permit, target, domain.as_deref()).await }
                    },
                )
                .await?;
            return Ok(PreparedUdpTransport::ready(project(transport)));
        }
        let mut dial = Some(open_physical);
        let mut last_error = None;
        for _ in 0..2 {
            match self.pool.checkout_speculative().await? {
                crate::session::SpeculativeCheckout::Shared { session, permit } => {
                    match session
                        .clone()
                        .open_packet(permit, target, target_domain)
                        .await
                    {
                        Ok(transport) => {
                            return Ok(PreparedUdpTransport::ready(project(transport)));
                        }
                        Err(OpenError::Refused(error)) => return Err(error),
                        Err(OpenError::Draining(error)) => {
                            ManagedSession::begin_drain(session.as_ref());
                            last_error = Some(error);
                        }
                        Err(OpenError::Session(error)) => {
                            self.pool.invalidate(&session);
                            last_error = Some(error);
                        }
                    }
                }
                crate::session::SpeculativeCheckout::Detached(mut reservation) => {
                    let rt = Arc::clone(runtime);
                    let options = self.options.clone();
                    let open_physical = dial.take().expect("speculative dial runs at most once");
                    let session = tokio::select! {
                        res = async move {
                            let physical = open_physical(rt, connect_timeout).await?;
                            connect(physical, &options).await
                        } => res?,
                        _ = reservation.cancelled() => anyhow::bail!("mux runtime retired"),
                    };
                    let permit = reservation.attach(&session)?;
                    let transport = session
                        .open_packet(permit, target, target_domain)
                        .await
                        .map_err(|error| match error {
                            OpenError::Session(e)
                            | OpenError::Draining(e)
                            | OpenError::Refused(e) => e,
                        })?;
                    return Ok(PreparedUdpTransport::new(async move {
                        reservation.commit()?;
                        Ok(project(transport))
                    }));
                }
            }
        }
        Err(last_error.expect("shared mux open attempts record an error"))
    }

    pub(crate) async fn warm<F, Fut>(
        &self,
        runtime: &Arc<NodeRuntime>,
        connect_timeout: Duration,
        open_physical: F,
    ) -> anyhow::Result<()>
    where
        F: FnOnce(Arc<NodeRuntime>, Duration) -> Fut + Clone + Send + 'static,
        Fut: Future<Output = anyhow::Result<Box<dyn AsyncReadWrite>>> + Send + 'static,
    {
        let rt = Arc::clone(runtime);
        let options = self.options.clone();
        runtime
            .scope_tasks(
                self.pool
                    .offer(move || async move {
                        let physical = open_physical(rt, connect_timeout).await?;
                        connect(physical, &options).await
                    })
                    .boxed(),
            )
            .await?;
        Ok(())
    }
}

pub(crate) async fn dial_cold_tcp(
    node: &Node,
    target: SocketAddr,
    target_domain: Option<&str>,
    connect_timeout: Duration,
    dial_fn: impl FnOnce(
        Arc<NodeRuntime>,
        SocketAddr,
        Option<&str>,
        Duration,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<ProxyStream>> + Send>>,
) -> anyhow::Result<ProxyStream> {
    let owner = NodeRuntime::try_ephemeral_guarded(node)?;
    let runtime = owner.runtime();
    let stream = dial_fn(runtime, target, target_domain, connect_timeout).await?;
    Ok(ProxyStream {
        stream: Box::new(crate::proxy::RuntimeOwnedIo {
            inner: stream.stream,
            _owner: owner,
        }),
        target_addr: stream.target_addr,
        target_domain: stream.target_domain,
    })
}

pub(crate) async fn dial_cold_udp(
    node: &Node,
    target: SocketAddr,
    target_domain: Option<&str>,
    connect_timeout: Duration,
    dial_fn: impl FnOnce(
        Arc<NodeRuntime>,
        SocketAddr,
        Option<&str>,
        Duration,
    ) -> Pin<
        Box<dyn Future<Output = anyhow::Result<Arc<dyn PacketTransport>>> + Send>,
    >,
) -> anyhow::Result<Arc<dyn PacketTransport>> {
    let owner = NodeRuntime::try_ephemeral_guarded(node)?;
    let runtime = owner.runtime();
    let inner = dial_fn(runtime, target, target_domain, connect_timeout).await?;
    Ok(crate::proxy::packet_transport_with_owner(inner, owner))
}

#[cfg(test)]
mod tests;
