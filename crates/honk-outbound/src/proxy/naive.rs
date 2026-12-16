//! NaiveProxy outbound handler (HTTP/2 CONNECT + Chrome TLS + Variant 1 padding).

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use honk_config::node::{NaiveConfig, Node};
use tokio::net::TcpStream;
use tracing::debug;

use super::http::{
    AbortOnDrop, H2ConnectStream, H2FlushDriverGuard, H2FlushState, H2FlushTrackIo, H3Session,
    basic_auth_header, dial_h3_session, format_authority, open_h2_connect_stream,
    open_h3_connect_stream,
};
use super::transport::{MaybeTls, maybe_tls_wrap_concrete};
use super::{
    AsyncReadWrite, MultiTargetTransport, PacketOutbound, PacketTransport, PreparedUdpTransport,
    ProbeableOutbound, ProxyStream, SharedSourceOutbound, TcpOutbound, TunnelDialOptions,
    TunnelUnsupported, WarmRequirement, WarmableOutbound,
};

mod padding;
pub use padding::{NaivePaddingStream, PaddingType, generate_padding_header};
#[cfg(test)]
mod tests;

use padding::{NaivePaddingStream, PaddingType, generate_padding_header, negotiate_reply_padding};

const H2_WINDOW_SIZE: u32 = 256 * 1024;
const H2_MAX_FRAME_SIZE: u32 = 16 * 1024;
const MAX_CONCURRENCY_SESSIONS: usize = 16;

#[derive(Debug)]
struct NaiveSession {
    send_request: tokio::sync::Mutex<h2::client::SendRequest<Bytes>>,
    flush: Arc<H2FlushState>,
    driver: Arc<AbortOnDrop>,
    closed: Arc<AtomicBool>,
}

impl NaiveSession {
    fn is_ready(&self) -> bool {
        !self.closed.load(Ordering::Acquire)
    }
}

#[derive(Debug, Clone)]
enum NaivePoolEntry {
    H2(Arc<NaiveSession>),
    H3(Arc<H3Session>),
}

impl NaivePoolEntry {
    fn is_ready(&self) -> bool {
        match self {
            Self::H2(s) => s.is_ready(),
            Self::H3(s) => s.is_ready(),
        }
    }

    fn is_in_use(&self) -> bool {
        match self {
            Self::H2(s) => Arc::strong_count(&s.driver) > 1,
            Self::H3(s) => Arc::strong_count(s) > 1,
        }
    }

    fn same_entry(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::H2(a), Self::H2(b)) => Arc::ptr_eq(a, b),
            (Self::H3(a), Self::H3(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

/// Generation-owned pool of persistent NaiveProxy H2/H3 sessions.
#[derive(Debug)]
pub struct NaiveRuntime {
    sessions: parking_lot::Mutex<Vec<NaivePoolEntry>>,
    next: AtomicUsize,
    max_sessions: usize,
    warm_retained: AtomicBool,
    retired: AtomicBool,
}

impl NaiveRuntime {
    pub fn from_node(node: &Node) -> Self {
        let max_sessions = node
            .naive()
            .and_then(|cfg| cfg.insecure_concurrency)
            .map_or(1, usize::from)
            .clamp(1, MAX_CONCURRENCY_SESSIONS);
        Self {
            sessions: parking_lot::Mutex::new(Vec::new()),
            next: AtomicUsize::new(0),
            max_sessions,
            warm_retained: AtomicBool::new(false),
            retired: AtomicBool::new(false),
        }
    }

    pub fn retire(&self) {
        self.retired.store(true, Ordering::Release);
        for entry in self.sessions.lock().drain(..) {
            if let NaivePoolEntry::H3(h3) = entry {
                h3.close_now();
            }
        }
    }

    pub fn shutdown(&self) {
        self.retire();
    }

    pub(crate) fn set_warm_retained(&self, retained: bool) {
        self.warm_retained.store(retained, Ordering::Release);
    }

    pub(crate) fn reap_unretained_idle(&self) -> usize {
        let min_live = usize::from(self.warm_retained.load(Ordering::Acquire));
        let mut sessions = self.sessions.lock();
        let before = sessions.len();
        let mut live = sessions.iter().filter(|s| s.is_ready()).count();
        sessions.retain(|s| {
            if !s.is_ready() {
                return false;
            }
            if s.is_in_use() || live <= min_live {
                return true;
            }
            live -= 1;
            false
        });
        before.saturating_sub(sessions.len())
    }

    pub fn live_session_count(&self) -> usize {
        let mut sessions = self.sessions.lock();
        sessions.retain(|session| session.is_ready());
        sessions.len()
    }

    fn next_usable(&self, want_quic: bool) -> Option<NaivePoolEntry> {
        let mut sessions = self.sessions.lock();
        sessions.retain(|session| {
            session.is_ready() && matches!(session, NaivePoolEntry::H3(_)) == want_quic
        });
        if sessions.len() < self.max_sessions {
            return None;
        }
        let idx = self.next.fetch_add(1, Ordering::Relaxed) % sessions.len();
        Some(sessions[idx].clone())
    }

    fn insert(&self, session: NaivePoolEntry) {
        if self.retired.load(Ordering::Acquire) || !session.is_ready() {
            return;
        }
        let mut sessions = self.sessions.lock();
        sessions.retain(|item| item.is_ready());
        if sessions.len() < self.max_sessions {
            sessions.push(session);
        }
    }

    fn remove(&self, session: &NaivePoolEntry) {
        self.sessions
            .lock()
            .retain(|item| !item.same_entry(session));
    }
}

#[derive(Debug)]
struct PooledH2ConnectStream {
    inner: H2ConnectStream,
    _session_owner: Arc<AbortOnDrop>,
}

impl tokio::io::AsyncRead for PooledH2ConnectStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for PooledH2ConnectStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn establish_h2_session(
    stream: Box<dyn AsyncReadWrite>,
) -> anyhow::Result<Arc<NaiveSession>> {
    let (tracked, flush_state) = H2FlushTrackIo::new(stream);
    let (send_request, connection) = h2::client::Builder::new()
        .initial_window_size(H2_WINDOW_SIZE)
        .initial_connection_window_size(H2_WINDOW_SIZE)
        .max_frame_size(H2_MAX_FRAME_SIZE)
        .max_concurrent_streams(1024)
        .handshake(tracked)
        .await?;
    let closed = Arc::new(AtomicBool::new(false));
    let closed_driver = Arc::clone(&closed);
    let flush_driver = Arc::clone(&flush_state);
    let driver = crate::runtime::spawn_owned(async move {
        let _guard = H2FlushDriverGuard(flush_driver);
        let _ = connection.await;
        closed_driver.store(true, Ordering::Release);
    })
    .ok_or_else(|| anyhow::anyhow!("NaiveProxy HTTP/2 session driver task owner is closed"))?;
    Ok(Arc::new(NaiveSession {
        send_request: tokio::sync::Mutex::new(send_request),
        flush: flush_state,
        driver: Arc::new(AbortOnDrop(Some(driver))),
        closed,
    }))
}

async fn connect_tls_stream(
    node: &Node,
    tcp: Option<TcpStream>,
    connect_timeout: Duration,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    match tokio::time::timeout(
        connect_timeout,
        maybe_tls_wrap_concrete(node, tcp, connect_timeout),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "NaiveProxy TLS handshake timeout"))??
    {
        MaybeTls::Tls(tls_stream) => {
            let alpn = tls_stream.ssl().selected_alpn_protocol();
            anyhow::ensure!(
                matches!(alpn, Some(b"h2") | None),
                "NaiveProxy requires HTTP/2 ALPN"
            );
            Ok(Box::new(crate::tls::TlsBatchStream::new(tls_stream)))
        }
        MaybeTls::Plain(_) => anyhow::bail!("NaiveProxy requires enabled TLS"),
    }
}

async fn open_naive_stream(
    session: &NaivePoolEntry,
    target: SocketAddr,
    target_domain: Option<&str>,
    config: &NaiveConfig,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    let authority = format_authority(target, target_domain, false);
    let auth = basic_auth_header(config.username.as_deref(), config.password.as_deref());
    let padding_enabled = config.padding_enabled();
    let pad_header = padding_enabled.then(generate_padding_header);
    let extra: Vec<(&str, &str)> = match pad_header.as_deref() {
        Some(pad) => vec![("padding", pad), ("padding-type-request", "1, 0")],
        None => Vec::new(),
    };

    let (headers, base_stream): (http::HeaderMap, Box<dyn AsyncReadWrite>) = match session {
        NaivePoolEntry::H2(h2_sess) => {
            let mut client = h2_sess.send_request.lock().await;
            let (headers, h2_stream) = open_h2_connect_stream(
                &mut client,
                &authority,
                auth.as_deref(),
                &config.headers,
                &extra,
                Some(Arc::clone(&h2_sess.flush)),
                None,
            )
            .await?;
            let pooled: Box<dyn AsyncReadWrite> = Box::new(PooledH2ConnectStream {
                inner: h2_stream,
                _session_owner: Arc::clone(&h2_sess.driver),
            });
            (headers, pooled)
        }
        NaivePoolEntry::H3(h3_sess) => {
            let (headers, h3_stream) = open_h3_connect_stream(
                h3_sess,
                &authority,
                auth.as_deref(),
                &config.headers,
                &extra,
            )
            .await?;
            (headers, Box::new(h3_stream))
        }
    };

    let padding_type = negotiate_reply_padding(&headers, padding_enabled);
    if padding_type == PaddingType::None {
        Ok(base_stream)
    } else {
        Ok(Box::new(NaivePaddingStream::new(base_stream, padding_type)))
    }
}

async fn dial_cold_stream(
    node: &Node,
    tcp: Option<TcpStream>,
    target: SocketAddr,
    target_domain: Option<&str>,
    config: &NaiveConfig,
    connect_timeout: Duration,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    let session = if config.quic {
        anyhow::ensure!(
            tcp.is_none(),
            "NaiveProxy QUIC cannot reuse a supplied TCP stream"
        );
        NaivePoolEntry::H3(
            dial_h3_session(
                node,
                config.quic_congestion_control.as_deref(),
                connect_timeout,
            )
            .await?,
        )
    } else {
        let tls_stream = connect_tls_stream(node, tcp, connect_timeout).await?;
        let h2 = tokio::time::timeout(connect_timeout, establish_h2_session(tls_stream))
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "NaiveProxy H2 handshake timeout")
            })??;
        NaivePoolEntry::H2(h2)
    };
    tokio::time::timeout(
        connect_timeout,
        open_naive_stream(&session, target, target_domain, config),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "NaiveProxy CONNECT timeout"))?
}

async fn dial_pooled_stream(
    pool: &NaiveRuntime,
    node: &Node,
    target: SocketAddr,
    target_domain: Option<&str>,
    config: &NaiveConfig,
    connect_timeout: Duration,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    if let Some(session) = pool.next_usable(config.quic) {
        match tokio::time::timeout(
            connect_timeout,
            open_naive_stream(&session, target, target_domain, config),
        )
        .await
        {
            Ok(Ok(wrapped)) => return Ok(wrapped),
            Ok(Err(_)) | Err(_) => pool.remove(&session),
        }
    }

    let session = if config.quic {
        NaivePoolEntry::H3(
            dial_h3_session(
                node,
                config.quic_congestion_control.as_deref(),
                connect_timeout,
            )
            .await?,
        )
    } else {
        let tls_stream = connect_tls_stream(node, None, connect_timeout).await?;
        let h2 = tokio::time::timeout(connect_timeout, establish_h2_session(tls_stream))
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "NaiveProxy H2 handshake timeout")
            })??;
        NaivePoolEntry::H2(h2)
    };
    pool.insert(session.clone());
    match tokio::time::timeout(
        connect_timeout,
        open_naive_stream(&session, target, target_domain, config),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "NaiveProxy CONNECT timeout"))?
    {
        Ok(wrapped) => Ok(wrapped),
        Err(error) => {
            pool.remove(&session);
            Err(error)
        }
    }
}

async fn open_uot_transport(
    node: &Node,
    runtime: Option<&crate::runtime::NodeRuntime>,
    target: SocketAddr,
    target_domain: Option<&str>,
    connect_timeout: Duration,
) -> anyhow::Result<Arc<super::uot::StreamUotTransport>> {
    let config = node
        .naive()
        .ok_or_else(|| anyhow::anyhow!("expected Naive outbound config"))?;
    anyhow::ensure!(
        config.udp_over_tcp,
        "NaiveProxy UDP requires udp_over_tcp: true"
    );
    node.validate_protocol()?;
    let uot_addr = SocketAddr::from(([0; 4], 0));
    let stream = match runtime.map(|rt| &rt.runtime) {
        Some(crate::runtime::ProtocolRuntime::Naive(pool)) => {
            dial_pooled_stream(
                pool,
                node,
                uot_addr,
                Some(super::uot::MAGIC_ADDRESS),
                config,
                connect_timeout,
            )
            .await?
        }
        _ => {
            dial_cold_stream(
                node,
                None,
                uot_addr,
                Some(super::uot::MAGIC_ADDRESS),
                config,
                connect_timeout,
            )
            .await?
        }
    };
    let request = super::uot::request(false, target, target_domain)?;
    Ok(Arc::new(super::uot::StreamUotTransport::new(
        stream,
        target,
        target_domain.map(Box::from),
        request,
        None,
        None,
    )))
}

/// NaiveProxy outbound handler (HTTP/2 CONNECT + Chrome TLS + padding).
#[derive(Default)]
pub struct NaiveProxyHandler;

impl NaiveProxyHandler {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl TcpOutbound for NaiveProxyHandler {
    fn confirms_target_on_open(&self) -> bool {
        true
    }

    async fn dial(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        let config = node
            .naive()
            .ok_or_else(|| anyhow::anyhow!("expected Naive outbound config"))?;
        if config.quic {
            node.validate_protocol()?;
            let wrapped =
                dial_cold_stream(node, None, target, target_domain, config, connect_timeout)
                    .await?;
            return Ok(ProxyStream {
                stream: wrapped,
                target_addr: target,
                target_domain: target_domain.map(str::to_owned),
            });
        }
        let addr = format!("{}:{}", node.host(), node.port);
        debug!("NaiveProxy: connecting to {} for target {}", addr, target);
        let stream = crate::dialer::OutboundDialer::from_node(node, connect_timeout)
            .connect_proxy_tcp(&addr)
            .await?;
        self.dial_with_tcp(node, target, target_domain, stream, connect_timeout)
            .await
    }

    async fn dial_with_tcp(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        tcp: TcpStream,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        let config = node
            .naive()
            .ok_or_else(|| anyhow::anyhow!("expected Naive outbound config"))?;
        node.validate_protocol()?;
        let wrapped = dial_cold_stream(
            node,
            Some(tcp),
            target,
            target_domain,
            config,
            connect_timeout,
        )
        .await?;
        Ok(ProxyStream {
            stream: wrapped,
            target_addr: target,
            target_domain: target_domain.map(str::to_owned),
        })
    }

    async fn dial_runtime(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        let node = runtime.node.as_ref();
        let config = node
            .naive()
            .ok_or_else(|| anyhow::anyhow!("expected Naive outbound config"))?;
        node.validate_protocol()?;
        let crate::runtime::ProtocolRuntime::Naive(pool) = &runtime.runtime else {
            return self
                .dial(node, target, target_domain, connect_timeout)
                .await;
        };

        let wrapped =
            dial_pooled_stream(pool, node, target, target_domain, config, connect_timeout).await?;
        Ok(ProxyStream {
            stream: wrapped,
            target_addr: target,
            target_domain: target_domain.map(str::to_owned),
        })
    }

    async fn dial_over(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        target_domain: Option<&str>,
        options: TunnelDialOptions,
    ) -> anyhow::Result<ProxyStream> {
        let node = runtime.node.as_ref();
        let config = node
            .naive()
            .ok_or_else(|| anyhow::anyhow!("expected Naive outbound config"))?;
        node.validate_protocol()?;
        let connector = crate::tls::build_connector(node)?;
        let server_name = node.tls_server_name();
        if connector.discovers_ech(&server_name) {
            return Err(TunnelUnsupported("tls ech discovery").into());
        }
        let tls_stream = tokio::time::timeout(
            options.connect_timeout,
            connector.connect(&server_name, carrier),
        )
        .await
        .map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, "NaiveProxy TLS handshake timeout")
        })??;
        let alpn = tls_stream.ssl().selected_alpn_protocol();
        anyhow::ensure!(
            matches!(alpn, Some(b"h2") | None),
            "NaiveProxy requires HTTP/2 ALPN"
        );
        let session = tokio::time::timeout(
            options.connect_timeout,
            establish_h2_session(Box::new(crate::tls::BatchRead::new(tls_stream))),
        )
        .await
        .map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, "NaiveProxy H2 handshake timeout")
        })??;
        let wrapped = tokio::time::timeout(
            options.connect_timeout,
            open_naive_stream(&NaivePoolEntry::H2(session), target, target_domain, config),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "NaiveProxy CONNECT timeout"))??;
        Ok(ProxyStream {
            stream: wrapped,
            target_addr: target,
            target_domain: target_domain.map(str::to_owned),
        })
    }
}

#[async_trait]
impl WarmableOutbound for NaiveProxyHandler {
    async fn warm(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        connect_timeout: Duration,
        _requirement: WarmRequirement,
    ) -> anyhow::Result<()> {
        let crate::runtime::ProtocolRuntime::Naive(pool) = &runtime.runtime else {
            return Ok(());
        };
        if pool.live_session_count() > 0 {
            return Ok(());
        }
        let node = runtime.node.as_ref();
        node.validate_protocol()?;
        let config = node
            .naive()
            .ok_or_else(|| anyhow::anyhow!("expected Naive outbound config"))?;
        let session = if config.quic {
            NaivePoolEntry::H3(
                dial_h3_session(
                    node,
                    config.quic_congestion_control.as_deref(),
                    connect_timeout,
                )
                .await?,
            )
        } else {
            let tls_stream = connect_tls_stream(node, None, connect_timeout).await?;
            let h2 = tokio::time::timeout(connect_timeout, establish_h2_session(tls_stream))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "NaiveProxy H2 handshake timeout")
                })??;
            NaivePoolEntry::H2(h2)
        };
        pool.insert(session);
        Ok(())
    }
}

#[async_trait]
impl SharedSourceOutbound for NaiveProxyHandler {
    async fn prepare_shared_source(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
        speculative: bool,
    ) -> anyhow::Result<PreparedUdpTransport<dyn MultiTargetTransport>> {
        let _ = speculative;
        let transport = open_uot_transport(
            runtime.node.as_ref(),
            Some(&runtime),
            target,
            target_domain,
            connect_timeout,
        )
        .await?;
        crate::runtime::flow_observation::milestone(
            crate::runtime::flow_observation::Milestone::TransportReady,
        );
        Ok(PreparedUdpTransport::ready(
            transport as Arc<dyn MultiTargetTransport>,
        ))
    }
}

#[async_trait]
impl PacketOutbound for NaiveProxyHandler {
    async fn dial_udp_transport(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        let transport =
            open_uot_transport(node, None, target, target_domain, connect_timeout).await?;
        crate::runtime::flow_observation::milestone(
            crate::runtime::flow_observation::Milestone::TransportReady,
        );
        Ok(transport)
    }

    async fn dial_udp_transport_runtime(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        let transport = open_uot_transport(
            runtime.node.as_ref(),
            Some(&runtime),
            target,
            target_domain,
            connect_timeout,
        )
        .await?;
        crate::runtime::flow_observation::milestone(
            crate::runtime::flow_observation::Milestone::TransportReady,
        );
        Ok(transport)
    }
}

#[async_trait]
impl ProbeableOutbound for NaiveProxyHandler {}
