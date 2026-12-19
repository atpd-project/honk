//! `honk-inbound`: Multi-protocol proxy server listeners built on the same
//! BoringSSL 5.2 + `quinn` stack as `honk-outbound`.

#[cfg(feature = "server-inbounds")]
mod anytls;
mod cloudflared;
mod direct;
#[cfg(feature = "server-inbounds")]
mod hysteria2;
mod mixed;
#[cfg(feature = "server-inbounds")]
mod mux;
#[cfg(feature = "server-inbounds")]
mod naive;
#[cfg(feature = "server-inbounds")]
mod reality;
mod redirect;
#[cfg(feature = "server-inbounds")]
mod shadow_tls;
#[cfg(feature = "server-inbounds")]
mod snell;
mod socks_addr;
#[cfg(target_os = "linux")]
mod splice;
#[cfg(feature = "server-inbounds")]
mod ss;
#[cfg(feature = "server-inbounds")]
mod ss2022;
pub mod ss_managed;
#[cfg(feature = "server-inbounds")]
mod tls;
mod tproxy;
#[cfg(feature = "server-inbounds")]
mod transport;
#[cfg(feature = "server-inbounds")]
mod trojan;
#[cfg(feature = "server-inbounds")]
mod tuic;
pub mod tun;
#[cfg(feature = "server-inbounds")]
mod vless;
#[cfg(feature = "server-inbounds")]
mod vmess;

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use honk_adapter::AsyncReadWrite;
use honk_adapter::normalize_ip;
pub use honk_adapter::{InboundMeta, InboundRouter, TargetAddr};
use honk_config::inbound::InboundConfig;
use honk_transport::tasks::AbortOnDrop;
use parking_lot::Mutex;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinHandle;
use tracing::{info, warn};

/// Default handshake timeout applied to inbound TLS/protocol handshakes.
#[allow(dead_code)]
pub(crate) const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Default idle timeout for unauthenticated REALITY fallback splice tunnels.
#[allow(dead_code)]
pub(crate) const FALLBACK_SPLICE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Default maximum concurrent inbound connections per listener.
#[allow(dead_code)]
pub(crate) const DEFAULT_MAX_INBOUND_CONNS: usize = 4096;
/// Default maximum concurrent inbound connections from a single source IP.
#[allow(dead_code)]
pub(crate) const DEFAULT_MAX_CONNS_PER_IP: usize = 256;

/// Shared shutdown signal broadcast to inbound listeners and their active
/// connection tasks when [`InboundServer::shutdown`] or [`Drop`] runs.
#[derive(Clone, Debug)]
pub(crate) struct InboundShutdown {
    rx: watch::Receiver<bool>,
}

impl InboundShutdown {
    #[allow(dead_code)]
    pub(crate) fn new_pair() -> (watch::Sender<bool>, Self) {
        let (tx, rx) = watch::channel(false);
        (tx, Self { rx })
    }

    #[allow(dead_code)]
    pub(crate) fn is_triggered(&self) -> bool {
        *self.rx.borrow()
    }

    #[allow(dead_code)]
    pub(crate) async fn cancelled(&mut self) {
        if *self.rx.borrow() {
            return;
        }
        let _ = self.rx.wait_for(|&stopped| stopped).await;
    }
}

/// Global + per-source-IP inbound connection concurrency limiter with RAII release.
#[derive(Clone)]
#[allow(dead_code)]
pub(crate) struct InboundConnLimiter {
    global: Arc<Semaphore>,
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
    max_per_ip: usize,
}

/// RAII connection permit returned by [`InboundConnLimiter::try_acquire`].
#[allow(dead_code)]
pub(crate) struct ConnPermit {
    _global: OwnedSemaphorePermit,
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl Drop for ConnPermit {
    fn drop(&mut self) {
        let mut map = self.per_ip.lock();
        if let Some(count) = map.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&self.ip);
            }
        }
    }
}

#[allow(dead_code)]
impl InboundConnLimiter {
    pub(crate) fn new(max_total: usize, max_per_ip: usize) -> Self {
        Self {
            global: Arc::new(Semaphore::new(max_total)),
            per_ip: Arc::new(Mutex::new(HashMap::new())),
            max_per_ip,
        }
    }

    pub(crate) fn default_limits() -> Self {
        Self::new(DEFAULT_MAX_INBOUND_CONNS, DEFAULT_MAX_CONNS_PER_IP)
    }

    pub(crate) fn try_acquire(&self, ip: IpAddr) -> Option<ConnPermit> {
        if self.max_per_ip == 0 {
            return None;
        }
        let global = Arc::clone(&self.global).try_acquire_owned().ok()?;
        let ip = normalize_ip(ip);
        let mut map = self.per_ip.lock();
        let count = map.entry(ip).or_insert(0);
        if *count >= self.max_per_ip {
            return None;
        }
        *count += 1;
        Some(ConnPermit {
            _global: global,
            per_ip: Arc::clone(&self.per_ip),
            ip,
        })
    }
}

fn is_transient_accept_error(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
    ) {
        return true;
    }
    #[cfg(unix)]
    if let Some(code) = err.raw_os_error() {
        return matches!(
            code,
            libc::EMFILE
                | libc::ENFILE
                | libc::ENOBUFS
                | libc::ENOMEM
                | libc::ECONNABORTED
                | libc::EPROTO
        );
    }
    #[cfg(windows)]
    if let Some(code) = err.raw_os_error() {
        // WSAEMFILE (10024), WSAENOBUFS (10055)
        return matches!(code, 10024 | 10055);
    }
    false
}

/// Accepts a TCP connection with exponential backoff (5ms..500ms) on transient
/// resource/handshake errors (`EMFILE`/`ENFILE`/`ECONNABORTED`, etc.) so an
/// accept loop never spins at 100% CPU under FD exhaustion.
#[allow(dead_code)]
pub(crate) async fn accept_with_backoff(
    listener: &tokio::net::TcpListener,
) -> io::Result<(tokio::net::TcpStream, SocketAddr)> {
    const INITIAL_BACKOFF: Duration = Duration::from_millis(5);
    const MAX_BACKOFF: Duration = Duration::from_millis(500);
    let mut backoff = INITIAL_BACKOFF;
    loop {
        match listener.accept().await {
            Ok(pair) => return Ok(pair),
            Err(err) if is_transient_accept_error(&err) => {
                warn!(
                    error = %err,
                    backoff_ms = backoff.as_millis() as u64,
                    "transient TCP accept error; backing off"
                );
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(MAX_BACKOFF);
            }
            Err(err) => return Err(err),
        }
    }
}

/// Manages active inbound server listeners and aborts them cleanly on drop.
pub struct InboundServer {
    tasks: Vec<JoinHandle<()>>,
    shutdown_tx: watch::Sender<bool>,
}

impl InboundServer {
    pub async fn start(
        inbounds: &[InboundConfig],
        router: Arc<dyn InboundRouter>,
    ) -> anyhow::Result<Self> {
        let (shutdown_tx, shutdown) = InboundShutdown::new_pair();
        let mut server = Self {
            tasks: Vec::new(),
            shutdown_tx,
        };
        if let Err(err) = server.start_all(inbounds, router, shutdown).await {
            server.abort_and_drain().await;
            return Err(err);
        }
        Ok(server)
    }

    async fn start_all(
        &mut self,
        inbounds: &[InboundConfig],
        router: Arc<dyn InboundRouter>,
        shutdown: InboundShutdown,
    ) -> anyhow::Result<()> {
        for cfg in inbounds {
            cfg.validate().map_err(anyhow::Error::msg)?;
            let cfg = cfg.clone();
            let router = Arc::clone(&router);
            if matches!(cfg, InboundConfig::Ebpf(_)) {
                continue;
            }
            if let InboundConfig::Tun(tun_cfg) = cfg {
                self.tasks.push(tun::spawn(*tun_cfg, router).await?);
                continue;
            }
            let listen = cfg.listen_addr().map_err(anyhow::Error::msg)?;
            let tag = cfg.tag().to_owned();
            let kind_str = cfg.kind().as_str();
            info!(
                inbound = %tag,
                kind = kind_str,
                %listen,
                "Starting inbound listener"
            );
            match cfg {
                InboundConfig::Mixed(c) => {
                    self.tasks.push(mixed::spawn(*c, listen, router).await?);
                }
                #[cfg(feature = "server-inbounds")]
                InboundConfig::Ss(c) => {
                    if let Some(cipher) = c.method.as_deref().and_then(ss2022::Ss2022Cipher::parse)
                    {
                        self.tasks
                            .extend(ss2022::spawn(*c, listen, cipher, router).await?);
                    } else {
                        self.tasks.extend(ss::spawn(*c, listen, router).await?);
                    }
                }
                #[cfg(feature = "server-inbounds")]
                InboundConfig::Vless(c) => {
                    self.tasks.push(vless::spawn(*c, listen, router).await?);
                }
                #[cfg(feature = "server-inbounds")]
                InboundConfig::Vmess(c) => {
                    self.tasks.push(vmess::spawn(*c, listen, router).await?);
                }
                #[cfg(feature = "server-inbounds")]
                InboundConfig::Hysteria2(c) => {
                    self.tasks.push(hysteria2::spawn(*c, listen, router).await?);
                }
                #[cfg(feature = "server-inbounds")]
                InboundConfig::Trojan(c) => {
                    self.tasks.push(trojan::spawn(*c, listen, router).await?);
                }
                #[cfg(feature = "server-inbounds")]
                InboundConfig::AnyTls(c) => {
                    self.tasks.push(anytls::spawn(*c, listen, router).await?);
                }
                #[cfg(feature = "server-inbounds")]
                InboundConfig::Tuic(c) => {
                    self.tasks.push(tuic::spawn(*c, listen, router).await?);
                }
                #[cfg(feature = "server-inbounds")]
                InboundConfig::Naive(c) => {
                    self.tasks
                        .push(naive::spawn(*c, listen, router, shutdown.clone()).await?);
                }
                #[cfg(feature = "server-inbounds")]
                InboundConfig::Snell(c) => {
                    self.tasks.push(snell::spawn(*c, listen, router).await?);
                }
                #[cfg(feature = "server-inbounds")]
                InboundConfig::ShadowTls(c) => {
                    self.tasks.push(shadow_tls::spawn(*c, listen).await?);
                }
                #[cfg(not(feature = "server-inbounds"))]
                InboundConfig::Ss(_)
                | InboundConfig::Vless(_)
                | InboundConfig::Vmess(_)
                | InboundConfig::Hysteria2(_)
                | InboundConfig::Trojan(_)
                | InboundConfig::AnyTls(_)
                | InboundConfig::Tuic(_)
                | InboundConfig::Naive(_)
                | InboundConfig::Snell(_)
                | InboundConfig::ShadowTls(_) => {
                    anyhow::bail!(
                        "inbound '{tag}' (type '{kind_str}') requires the 'server-inbounds' Cargo feature (disabled in client-only builds)"
                    );
                }
                InboundConfig::Tun(_) | InboundConfig::Ebpf(_) => {
                    unreachable!("handled before listen_addr")
                }
                InboundConfig::Redirect(c) => {
                    self.tasks
                        .push(redirect::spawn(c, listen, router, shutdown.clone()).await?);
                }
                InboundConfig::TProxy(c) => {
                    self.tasks.extend(tproxy::spawn(c, listen, router).await?);
                }
                InboundConfig::Direct(c) => {
                    self.tasks.extend(direct::spawn(c, listen, router).await?);
                }
                InboundConfig::Cloudflared(c) => {
                    self.tasks
                        .push(cloudflared::spawn(c, listen, router).await?);
                }
            }
        }
        Ok(())
    }

    fn stop_all(&mut self) {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks.drain(..) {
            task.abort();
        }
    }

    async fn abort_and_drain(&mut self) {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks.drain(..) {
            task.abort();
            let _ = task.await;
        }
    }

    pub fn shutdown(mut self) {
        self.stop_all();
    }
}

impl Drop for InboundServer {
    fn drop(&mut self) {
        self.stop_all();
    }
}

#[cfg(not(target_os = "windows"))]
pub(crate) async fn bind_tcp_listener(
    listen: std::net::SocketAddr,
) -> io::Result<tokio::net::TcpListener> {
    tokio::net::TcpListener::bind(listen).await
}

#[cfg(target_os = "windows")]
pub(crate) async fn bind_tcp_listener(
    listen: std::net::SocketAddr,
) -> io::Result<tokio::net::TcpListener> {
    let domain = if listen.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let sock = socket2::Socket::new(domain, socket2::Type::STREAM, None)?;
    // Set SO_RCVBUF before listen() so accepted loopback sockets inherit a
    // larger TCP receive window during the 3-way handshake, avoiding 64 KiB
    // AFD stalls on single-stream bulk transfers without disabling dynamic send
    // buffering (SO_SNDBUF stays untouched).
    let _ = sock.set_recv_buffer_size(512 * 1024);
    sock.set_nonblocking(true)?;
    sock.bind(&listen.into())?;
    sock.listen(1024)?;
    tokio::net::TcpListener::from_std(sock.into())
}

#[cfg(target_os = "linux")]
async fn relay_plain_tcp(a: tokio::net::TcpStream, b: tokio::net::TcpStream, label: &str) {
    splice::relay_tcp_splice(a, b, label).await;
}

#[cfg(not(target_os = "linux"))]
async fn copy_lazy(
    src: tokio::net::tcp::OwnedReadHalf,
    mut dst: tokio::net::tcp::OwnedWriteHalf,
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;

    // Idle connections hold no relay buffer until their first byte arrives.
    src.readable().await?;
    let mut src = tokio::io::BufReader::with_capacity(256 * 1024, src);
    tokio::io::copy_buf(&mut src, &mut dst).await?;
    dst.shutdown().await
}

#[cfg(not(target_os = "linux"))]
async fn relay_plain_tcp(a: tokio::net::TcpStream, b: tokio::net::TcpStream, label: &str) {
    let (ar, aw) = a.into_split();
    let (br, bw) = b.into_split();
    let res = tokio::task::coop::unconstrained(async {
        tokio::try_join!(copy_lazy(ar, bw), copy_lazy(br, aw))
    })
    .await;
    if let Err(err) = res {
        warn!(inbound = label, error = %err, "inbound TCP relay ended with error");
    }
}

async fn relay_vless_plain_then_fast(
    mut tcp_a: tokio::net::TcpStream,
    mut boxed_b: Box<dyn AsyncReadWrite>,
    label: &str,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut c2s_buf = [0u8; 4096];
    let mut s2c_buf = [0u8; 16 * 1024];
    let mut c2s_eof = false;

    loop {
        let s2c_res = if c2s_eof {
            boxed_b.read(&mut s2c_buf).await
        } else {
            tokio::select! {
                biased;
                res = tcp_a.read(&mut c2s_buf) => {
                    match res {
                        Ok(0) => {
                            c2s_eof = true;
                            let _ = boxed_b.shutdown().await;
                        }
                        Ok(n) => {
                            if let Err(err) = boxed_b.write_all(&c2s_buf[..n]).await {
                                warn!(inbound = label, error = %err, "VLESS plain client handshake write failed");
                                return;
                            }
                        }
                        Err(err) => {
                            warn!(inbound = label, error = %err, "VLESS plain client handshake read failed");
                            return;
                        }
                    }
                    continue;
                }
                res = boxed_b.read(&mut s2c_buf) => res,
            }
        };

        match s2c_res {
            Ok(0) => {
                let _ = tcp_a.shutdown().await;
                return;
            }
            Ok(n) => {
                if let Err(err) = tcp_a.write_all(&s2c_buf[..n]).await {
                    warn!(inbound = label, error = %err, "VLESS plain client response forward failed");
                    return;
                }
                match honk_outbound::proxy::try_unwrap_plain_tcp(boxed_b) {
                    Ok((tcp_b, _guard)) => {
                        if c2s_eof {
                            // Client already closed its write half; drain remaining server -> client via splice/copy.
                            let mut tcp_b = tcp_b;
                            let _ = tokio::io::copy(&mut tcp_b, &mut tcp_a).await;
                            let _ = tcp_a.shutdown().await;
                        } else {
                            relay_plain_tcp(tcp_a, tcp_b, label).await;
                        }
                        return;
                    }
                    Err(mut still_wrapped) => {
                        warn!(
                            inbound = label,
                            "VLESS plain unwrap failed; falling back to copy_bidirectional"
                        );
                        if let Err(err) = tokio::io::copy_bidirectional_with_sizes(
                            &mut tcp_a,
                            &mut still_wrapped,
                            256 * 1024,
                            256 * 1024,
                        )
                        .await
                        {
                            warn!(inbound = label, error = %err, "inbound TCP relay ended with error");
                        }
                        return;
                    }
                }
            }
            Err(err) => {
                warn!(inbound = label, error = %err, "VLESS plain server handshake read failed");
                return;
            }
        }
    }
}

pub async fn relay_bidirectional<A, B>(a: A, b: B, label: &str)
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + 'static,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + 'static,
{
    relay_bidirectional_with_reply_prefix(a, b, &[], label).await;
}

pub(crate) async fn relay_bidirectional_with_reply_prefix<A, B>(
    a: A,
    b: B,
    reply_prefix: &[u8],
    label: &str,
) where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + 'static,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + 'static,
{
    let (mut a, mut b) = {
        use std::any::{Any, TypeId};
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpStream;

        if TypeId::of::<A>() == TypeId::of::<TcpStream>()
            && TypeId::of::<B>() == TypeId::of::<Box<dyn AsyncReadWrite>>()
        {
            let boxed_b = *(Box::new(b) as Box<dyn Any>)
                .downcast::<Box<dyn AsyncReadWrite>>()
                .expect("checked TypeId");
            match honk_outbound::proxy::try_unwrap_plain_tcp(boxed_b) {
                Ok((tcp_b, _guard)) => {
                    let mut tcp_a = *(Box::new(a) as Box<dyn Any>)
                        .downcast::<TcpStream>()
                        .expect("checked TypeId");
                    if !reply_prefix.is_empty()
                        && let Err(err) = tcp_a.write_all(reply_prefix).await
                    {
                        warn!(
                            inbound = label,
                            error = %err,
                            "inbound TCP reply prefix write failed"
                        );
                        return;
                    }
                    relay_plain_tcp(tcp_a, tcp_b, label).await;
                    return;
                }
                Err(boxed_b) => {
                    if let Some(runtime) = honk_outbound::proxy::relay_runtime(&*boxed_b) {
                        let tcp_a = *(Box::new(a) as Box<dyn Any>)
                            .downcast::<TcpStream>()
                            .expect("checked TypeId");
                        relay_on_runtime(runtime, tcp_a, boxed_b, reply_prefix, label).await;
                        return;
                    }
                    if reply_prefix.is_empty()
                        && honk_outbound::proxy::is_plain_vless_tcp(&*boxed_b)
                    {
                        let tcp_a = *(Box::new(a) as Box<dyn Any>)
                            .downcast::<TcpStream>()
                            .expect("checked TypeId");
                        relay_vless_plain_then_fast(tcp_a, boxed_b, label).await;
                        return;
                    }
                    let b = *(Box::new(boxed_b) as Box<dyn Any>)
                        .downcast::<B>()
                        .expect("original B");
                    (a, b)
                }
            }
        } else {
            (a, b)
        }
    };

    if let Err(err) =
        tokio::task::coop::unconstrained(adaptive_copy_bidirectional(&mut a, &mut b, reply_prefix))
            .await
    {
        warn!(inbound = label, error = %err, "inbound TCP relay ended with error");
    }
}

/// Relays on `runtime` instead of the caller's, moving the inbound socket's
/// registration there; aborting the caller aborts the relay.
async fn relay_on_runtime(
    runtime: tokio::runtime::Handle,
    a: tokio::net::TcpStream,
    mut b: Box<dyn honk_adapter::AsyncReadWrite>,
    reply_prefix: &[u8],
    label: &str,
) {
    let a = match a.into_std() {
        Ok(a) => a,
        Err(err) => {
            warn!(inbound = label, error = %err, "inbound TCP relay handoff failed");
            return;
        }
    };
    let reply_prefix = reply_prefix.to_vec();
    let task = runtime.spawn(async move {
        let mut a = tokio::net::TcpStream::from_std(a)?;
        tokio::task::coop::unconstrained(adaptive_copy_bidirectional(&mut a, &mut b, &reply_prefix))
            .await
    });
    let _abort = AbortOnDrop(Some(task.abort_handle()));
    match task.await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => warn!(inbound = label, error = %err, "inbound TCP relay ended with error"),
        Err(err) if err.is_cancelled() => {}
        Err(err) => warn!(inbound = label, error = %err, "inbound TCP relay task failed"),
    }
}

#[cfg(feature = "server-inbounds")]
pub(crate) struct TtlReplayFilter<K> {
    ttl: Duration,
    max_entries: usize,
    entries: HashMap<K, std::time::Instant>,
    order: std::collections::VecDeque<(K, std::time::Instant)>,
}

#[cfg(feature = "server-inbounds")]
impl<K: Copy + Eq + std::hash::Hash> TtlReplayFilter<K> {
    pub(crate) fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            ttl,
            max_entries: max_entries.max(1),
            entries: HashMap::new(),
            order: std::collections::VecDeque::new(),
        }
    }

    pub(crate) fn check_and_insert(&mut self, key: K, now: std::time::Instant) -> bool {
        while let Some(&(_, inserted_at)) = self.order.front() {
            if now.saturating_duration_since(inserted_at) >= self.ttl {
                if let Some((old_key, old_ts)) = self.order.pop_front()
                    && self.entries.get(&old_key) == Some(&old_ts)
                {
                    self.entries.remove(&old_key);
                }
            } else {
                break;
            }
        }

        if let Some(&inserted_at) = self.entries.get(&key)
            && now.saturating_duration_since(inserted_at) < self.ttl
        {
            return false;
        }

        while self.entries.len() >= self.max_entries {
            let Some((old_key, old_ts)) = self.order.pop_front() else {
                self.entries.clear();
                break;
            };
            if self.entries.get(&old_key) == Some(&old_ts) {
                self.entries.remove(&old_key);
            }
        }

        self.entries.insert(key, now);
        self.order.push_back((key, now));
        true
    }
}

#[cfg(feature = "server-inbounds")]
pub(crate) async fn copy_one_way_adaptive<R, W>(reader: &mut R, writer: &mut W) -> io::Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut dir = CopyDir::new(&[]);
    tokio::task::coop::unconstrained(std::future::poll_fn(|cx| dir.poll_step(cx, reader, writer)))
        .await
}

/// Inline stack/future head pre-reader avoiding a `512 B` heap `BufReader` and
/// `Vec` copy on every accepted VLESS/Trojan connection.
#[cfg(feature = "server-inbounds")]
pub(crate) struct HeadBuf<S> {
    inner: S,
    buf: [u8; 512],
    pos: usize,
    len: usize,
    bypass: bool,
}

#[cfg(feature = "server-inbounds")]
impl<S> HeadBuf<S> {
    pub(crate) fn new(inner: S) -> Self {
        Self {
            inner,
            buf: [0u8; 512],
            pos: 0,
            len: 0,
            bypass: false,
        }
    }

    pub(crate) fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    pub(crate) fn finish_head(&mut self) {
        self.bypass = true;
    }

    pub(crate) fn into_parts(self) -> (S, [u8; 512], usize, usize) {
        (self.inner, self.buf, self.pos, self.len)
    }
}

#[cfg(feature = "server-inbounds")]
impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for HeadBuf<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        dst: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        use std::task::{Poll, ready};

        let this = self.as_mut().get_mut();
        if this.pos < this.len {
            let n = dst.remaining().min(this.len - this.pos);
            dst.put_slice(&this.buf[this.pos..this.pos + n]);
            this.pos += n;
            return Poll::Ready(Ok(()));
        }
        if this.bypass || dst.remaining() >= this.buf.len() {
            return std::pin::Pin::new(&mut this.inner).poll_read(cx, dst);
        }
        let mut rb = tokio::io::ReadBuf::new(&mut this.buf);
        ready!(std::pin::Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
        let filled = rb.filled().len();
        if filled == 0 {
            return Poll::Ready(Ok(()));
        }
        let n = dst.remaining().min(filled);
        dst.put_slice(&this.buf[..n]);
        this.pos = n;
        this.len = filled;
        Poll::Ready(Ok(()))
    }
}

#[cfg(feature = "server-inbounds")]
impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for HeadBuf<S> {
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

const RELAY_BUF_MIN: usize = 4 * 1024;
// 288 KiB = 294,912 bytes: fits four max SS-2022 wire chunks (4 × 65,569 = 262,276 bytes)
// plus carry headroom so steady-state reads avoid ~65 KiB tail double-copy.
const RELAY_BUF_MAX: usize = 288 * 1024;
#[cfg(target_os = "windows")]
const RELAY_POLL_BUDGET: usize = 512 * 1024;
#[cfg(not(target_os = "windows"))]
const RELAY_POLL_BUDGET: usize = 4 * 1024 * 1024;

#[allow(clippy::large_enum_variant)]
enum RelayBuf {
    Inline([std::mem::MaybeUninit<u8>; RELAY_BUF_MIN]),
    Bulk(Box<[std::mem::MaybeUninit<u8>]>),
}

impl RelayBuf {
    fn inline() -> Self {
        Self::Inline([std::mem::MaybeUninit::uninit(); RELAY_BUF_MIN])
    }

    fn as_slice(&self) -> &[std::mem::MaybeUninit<u8>] {
        match self {
            Self::Inline(buf) => buf,
            Self::Bulk(buf) => buf,
        }
    }

    fn as_mut_slice(&mut self) -> &mut [std::mem::MaybeUninit<u8>] {
        match self {
            Self::Inline(buf) => buf,
            Self::Bulk(buf) => buf,
        }
    }

    fn len(&self) -> usize {
        self.as_slice().len()
    }

    fn promote_bulk(&mut self) {
        if matches!(self, Self::Inline(_)) {
            *self = Self::Bulk(Box::new_uninit_slice(RELAY_BUF_MAX));
        }
    }
}

struct CopyDir {
    buf: RelayBuf,
    pos: usize,
    len: usize,
    reserved_prefix: usize,
    need_flush: bool,
    promote_bulk: bool,
    shutting_down: bool,
    done: bool,
}

impl CopyDir {
    fn new(prefix: &[u8]) -> Self {
        debug_assert!(prefix.len() <= RELAY_BUF_MIN / 2);
        let mut buf = RelayBuf::inline();
        if !prefix.is_empty() {
            for (dst, &b) in buf.as_mut_slice()[..prefix.len()].iter_mut().zip(prefix) {
                dst.write(b);
            }
        }
        Self {
            buf,
            pos: 0,
            len: 0,
            reserved_prefix: prefix.len(),
            need_flush: false,
            promote_bulk: false,
            shutting_down: false,
            done: false,
        }
    }

    fn poll_step<R, W>(
        &mut self,
        cx: &mut std::task::Context<'_>,
        rd: &mut R,
        wr: &mut W,
    ) -> std::task::Poll<io::Result<()>>
    where
        R: tokio::io::AsyncRead + Unpin,
        W: tokio::io::AsyncWrite + Unpin,
    {
        use std::pin::Pin;
        use std::task::{Poll, ready};

        if self.done {
            return Poll::Ready(Ok(()));
        }

        let mut poll_bytes = 0usize;
        loop {
            while self.pos < self.len {
                // SAFETY: `reserved_prefix` and `poll_read` initialized `buf[..self.len]`.
                let pending = unsafe {
                    std::slice::from_raw_parts(
                        self.buf.as_slice().as_ptr().add(self.pos).cast::<u8>(),
                        self.len - self.pos,
                    )
                };
                match Pin::new(&mut *wr).poll_write(cx, pending) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                    }
                    Poll::Ready(Ok(written)) => {
                        self.need_flush = true;
                        self.pos += written;
                        poll_bytes += written;
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            self.pos = 0;
            self.len = 0;

            if self.shutting_down {
                if self.need_flush {
                    ready!(Pin::new(&mut *wr).poll_flush(cx))?;
                    self.need_flush = false;
                }
                ready!(Pin::new(&mut *wr).poll_shutdown(cx))?;
                self.done = true;
                return Poll::Ready(Ok(()));
            }

            if poll_bytes >= RELAY_POLL_BUDGET {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }

            if self.promote_bulk {
                self.buf.promote_bulk();
                self.promote_bulk = false;
            }

            let reserved = self.reserved_prefix;
            let mut rb = tokio::io::ReadBuf::uninit(&mut self.buf.as_mut_slice()[reserved..]);
            match Pin::new(&mut *rd).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        if reserved > 0 {
                            self.len = reserved;
                            self.reserved_prefix = 0;
                        }
                        self.shutting_down = true;
                        continue;
                    }
                    self.len = reserved + n;
                    self.reserved_prefix = 0;
                    if self.len == self.buf.len() && self.buf.len() < RELAY_BUF_MAX {
                        self.promote_bulk = true;
                    }
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => {
                    if self.need_flush {
                        match Pin::new(&mut *wr).poll_flush(cx) {
                            Poll::Ready(Ok(())) => self.need_flush = false,
                            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                            Poll::Pending => {}
                        }
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

async fn adaptive_copy_bidirectional<A, B>(
    a: &mut A,
    b: &mut B,
    b_to_a_prefix: &[u8],
) -> io::Result<()>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use std::task::Poll;

    let mut a2b = CopyDir::new(&[]);
    let mut b2a = CopyDir::new(b_to_a_prefix);
    std::future::poll_fn(|cx| {
        let a_res = a2b.poll_step(cx, a, b)?;
        let b_res = b2a.poll_step(cx, b, a)?;
        if a_res.is_ready() && b_res.is_ready() {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    })
    .await
}

/// Multi-record read coalescer for framed transports such as `tokio_boring::SslStream`
/// whose `poll_read` yields at most one TLS record (<=16 KiB) per call.
///
/// Only loops when a full 16 KiB record is returned so small HTTP keep-alive
/// requests never pay an extra `WouldBlock` poll.
#[cfg(feature = "server-inbounds")]
pub(crate) struct CoalescedRead<S> {
    inner: S,
    pending_err: Option<io::Error>,
    eof: bool,
}

#[cfg(feature = "server-inbounds")]
impl<S> std::fmt::Debug for CoalescedRead<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoalescedRead")
            .field("eof", &self.eof)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "server-inbounds")]
impl<S> CoalescedRead<S> {
    pub(crate) fn new(inner: S) -> Self {
        Self {
            inner,
            pending_err: None,
            eof: false,
        }
    }
}

#[cfg(feature = "server-inbounds")]
impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for CoalescedRead<S> {
    #[inline]
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        use std::task::Poll;

        let this = self.as_mut().get_mut();
        if let Some(err) = this.pending_err.take() {
            return Poll::Ready(Err(err));
        }
        if this.eof || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut copied = false;
        loop {
            let before = buf.filled().len();
            match std::pin::Pin::new(&mut this.inner).poll_read(cx, buf) {
                Poll::Pending => {
                    return if copied {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    };
                }
                Poll::Ready(Err(e)) => {
                    if copied {
                        this.pending_err = Some(e);
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => {
                    let n = buf.filled().len() - before;
                    if n == 0 {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    copied = true;
                    if n < 16 * 1024 || buf.remaining() == 0 {
                        return Poll::Ready(Ok(()));
                    }
                }
            }
        }
    }
}

#[cfg(feature = "server-inbounds")]
impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for CoalescedRead<S> {
    #[inline]
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    #[inline]
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    #[inline]
    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, ReadBuf};

    #[tokio::test]
    async fn coalesced_read_merges_full_records_and_stops_on_short_reads() {
        use tokio::io::AsyncReadExt;

        struct ReadyThenErr {
            step: usize,
        }

        impl AsyncRead for ReadyThenErr {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                self.step += 1;
                match self.step {
                    1 => {
                        buf.put_slice(&vec![0xaa; 16 * 1024]);
                        Poll::Ready(Ok(()))
                    }
                    2 => {
                        buf.put_slice(&vec![0xbb; 16 * 1024]);
                        Poll::Ready(Ok(()))
                    }
                    3 => Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, "boom"))),
                    4 => {
                        buf.put_slice(b"short");
                        Poll::Ready(Ok(()))
                    }
                    _ => panic!("short read should not trigger an extra poll"),
                }
            }
        }

        let mut reader = CoalescedRead::new(ReadyThenErr { step: 0 });
        let mut out = vec![0u8; 64 * 1024];
        let n = reader.read(&mut out).await.unwrap();
        assert_eq!(n, 32 * 1024);
        assert!(out[..16 * 1024].iter().all(|&b| b == 0xaa));
        assert!(out[16 * 1024..32 * 1024].iter().all(|&b| b == 0xbb));
        let err = reader.read(&mut out).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let short = reader.read(&mut out).await.unwrap();
        assert_eq!(&out[..short], b"short");
    }
}

#[cfg(test)]
mod adaptive_relay_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn adaptive_relay_coalesces_reply_prefix_with_first_upstream_chunk() {
        let (mut cli_end, srv_end) = tokio::io::duplex(4096);
        let (up_srv, mut up_end) = tokio::io::duplex(4096);

        let relay = tokio::spawn(async move {
            relay_bidirectional_with_reply_prefix(srv_end, up_srv, &[0x00, 0x00], "test").await;
        });

        cli_end.write_all(b"ping").await.unwrap();
        let mut req = [0u8; 4];
        up_end.read_exact(&mut req).await.unwrap();
        assert_eq!(&req, b"ping");

        up_end.write_all(b"pong").await.unwrap();
        up_end.shutdown().await.unwrap();
        cli_end.shutdown().await.unwrap();

        let mut resp = Vec::new();
        cli_end.read_to_end(&mut resp).await.unwrap();
        assert_eq!(&resp, b"\x00\x00pong");
        relay.await.unwrap();
    }

    /// A `current_thread` runtime on its own thread, like the Windows QUIC thread.
    fn side_runtime() -> (
        tokio::runtime::Handle,
        tokio::sync::oneshot::Sender<()>,
        std::thread::JoinHandle<()>,
    ) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let handle = runtime.handle().clone();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let thread = std::thread::spawn(move || {
            let _ = runtime.block_on(stopped);
        });
        (handle, stop, thread)
    }

    async fn tcp_pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, accepted) =
            tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
        (client.unwrap(), accepted.unwrap().0)
    }

    /// Records the thread that last read the upstream side.
    #[derive(Debug)]
    struct ThreadProbe {
        inner: tokio::io::DuplexStream,
        read_on: std::sync::Arc<std::sync::Mutex<Option<std::thread::ThreadId>>>,
    }

    impl tokio::io::AsyncRead for ThreadProbe {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            *self.read_on.lock().unwrap() = Some(std::thread::current().id());
            std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl tokio::io::AsyncWrite for ThreadProbe {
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

    #[tokio::test]
    async fn relay_on_runtime_relays_intact_on_the_target_runtime() {
        let (handle, stop, thread) = side_runtime();
        let side_thread = thread.thread().id();
        let (mut client, inbound) = tcp_pair().await;
        let (up_srv, mut up_end) = tokio::io::duplex(64 * 1024);
        let read_on = std::sync::Arc::default();
        let probe = ThreadProbe {
            inner: up_srv,
            read_on: std::sync::Arc::clone(&read_on),
        };
        let relay = tokio::spawn(async move {
            relay_on_runtime(handle, inbound, Box::new(probe), &[0x00, 0x00], "handoff").await;
        });

        client.write_all(b"ping").await.unwrap();
        let mut ping = [0u8; 4];
        up_end.read_exact(&mut ping).await.unwrap();
        assert_eq!(&ping, b"ping");

        let payload: Vec<u8> = (0..512 * 1024).map(|i| (i % 251) as u8).collect();
        let sent = payload.clone();
        let writer = tokio::spawn(async move {
            up_end.write_all(&sent).await.unwrap();
            up_end.shutdown().await.unwrap();
            up_end
        });
        client.shutdown().await.unwrap();
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        assert_eq!(&got[..2], &[0x00, 0x00]);
        assert_eq!(&got[2..], &payload[..]);
        let _ = writer.await.unwrap();
        relay.await.unwrap();

        assert_eq!(*read_on.lock().unwrap(), Some(side_thread));
        stop.send(()).unwrap();
        thread.join().unwrap();
    }

    #[tokio::test]
    async fn relay_on_runtime_aborts_with_its_caller() {
        let (handle, stop, thread) = side_runtime();
        let (mut client, inbound) = tcp_pair().await;
        let (up_srv, mut up_end) = tokio::io::duplex(4096);
        let relay = tokio::spawn(async move {
            relay_on_runtime(handle, inbound, Box::new(up_srv), &[], "abort").await;
        });
        client.write_all(b"x").await.unwrap();
        let mut one = [0u8; 1];
        up_end.read_exact(&mut one).await.unwrap();

        relay.abort();
        let _ = relay.await;
        let mut rest = [0u8; 1];
        let eof = tokio::time::timeout(std::time::Duration::from_secs(5), client.read(&mut rest))
            .await
            .expect("aborting the caller closes the relayed socket");
        assert_eq!(eof.unwrap(), 0);
        stop.send(()).unwrap();
        thread.join().unwrap();
    }

    #[tokio::test]
    async fn adaptive_relay_promotes_to_bulk_across_large_payload() {
        let (cli_end, srv_end) = tokio::io::duplex(64 * 1024);
        let (up_srv, mut up_end) = tokio::io::duplex(64 * 1024);
        let (mut cli_rd, mut cli_wr) = tokio::io::split(cli_end);

        let relay = tokio::spawn(async move {
            relay_bidirectional_with_reply_prefix(srv_end, up_srv, &[0x00, 0x00], "bulk").await;
        });

        let payload: Vec<u8> = (0..512 * 1024).map(|i| (i % 251) as u8).collect();
        let send_p = payload.clone();
        let writer = tokio::spawn(async move {
            up_end.write_all(&send_p).await.unwrap();
            up_end.shutdown().await.unwrap();
            let _ = cli_wr.shutdown().await;
            up_end
        });

        let mut got = Vec::new();
        cli_rd.read_to_end(&mut got).await.unwrap();
        assert_eq!(&got[..2], &[0x00, 0x00]);
        assert_eq!(&got[2..], &payload);
        let _ = writer.await.unwrap();
        relay.await.unwrap();
    }

    #[tokio::test]
    async fn head_buf_pre_reads_and_exposes_leftover_zero_alloc() {
        let (mut cli, srv) = tokio::io::duplex(1024);
        cli.write_all(b"HEADBODY").await.unwrap();
        cli.shutdown().await.unwrap();

        let mut hb = HeadBuf::new(srv);
        let mut head = [0u8; 4];
        hb.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"HEAD");

        let (_inner, buf, pos, len) = hb.into_parts();
        assert_eq!(&buf[pos..len], b"BODY");
    }
}

#[cfg(all(test, target_os = "linux"))]
mod relay_downcast_tests {
    use super::*;
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn boxed_async_read_write_downcasts_inner_tcp_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (c, _) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let boxed: Box<dyn AsyncReadWrite> = Box::new(c.unwrap());
        assert!((*boxed).as_any().is::<TcpStream>());
        let tcp = boxed.into_any().downcast::<TcpStream>();
        assert!(tcp.is_ok());
    }
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    use async_trait::async_trait;
    use honk_config::inbound::MixedInboundConfig;
    use tokio::net::TcpListener;

    struct NoopRouter;

    #[async_trait]
    impl InboundRouter for NoopRouter {
        async fn open_tcp(
            &self,
            _meta: &InboundMeta,
            _target: &TargetAddr,
        ) -> io::Result<Box<dyn AsyncReadWrite>> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "unused"))
        }

        async fn open_udp(
            &self,
            _meta: &InboundMeta,
            _target: &TargetAddr,
        ) -> io::Result<Arc<dyn honk_adapter::PacketTransport>> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "unused"))
        }
    }

    #[tokio::test]
    async fn start_rolls_back_previous_listeners_on_partial_failure() {
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port1 = probe.local_addr().unwrap().port();
        drop(probe);

        let blocker = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port2 = blocker.local_addr().unwrap().port();

        let inbounds = vec![
            InboundConfig::Mixed(Box::new(MixedInboundConfig {
                tag: "m1".to_owned(),
                listen: Some("127.0.0.1".to_owned()),
                listen_port: Some(port1),
                udp: false,
                ..Default::default()
            })),
            InboundConfig::Mixed(Box::new(MixedInboundConfig {
                tag: "m2".to_owned(),
                listen: Some("127.0.0.1".to_owned()),
                listen_port: Some(port2),
                udp: false,
                ..Default::default()
            })),
        ];

        let res = InboundServer::start(&inbounds, Arc::new(NoopRouter)).await;
        assert!(res.is_err(), "second inbound should fail on port conflict");

        let rebound = TcpListener::bind(("127.0.0.1", port1)).await;
        assert!(
            rebound.is_ok(),
            "first listener must be aborted and its port rebound immediately after rollback"
        );
        drop(blocker);
    }

    #[test]
    fn conn_limiter_enforces_global_and_per_ip_caps_with_raii_release() {
        let limiter = InboundConnLimiter::new(3, 2);
        let ip_a: IpAddr = "127.0.0.1".parse().unwrap();
        let ip_a_v6_mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let ip_b: IpAddr = "127.0.0.2".parse().unwrap();

        let p1 = limiter.try_acquire(ip_a).expect("first permit for ip_a");
        let p2 = limiter.try_acquire(ip_a).expect("second permit for ip_a");
        assert!(
            limiter.try_acquire(ip_a).is_none(),
            "per-IP cap must reject 3rd permit for ip_a"
        );
        assert!(
            limiter.try_acquire(ip_a_v6_mapped).is_none(),
            "IPv4-mapped IPv6 must share ip_a per-IP bucket"
        );

        let p3 = limiter.try_acquire(ip_b).expect("first permit for ip_b");
        assert!(
            limiter.try_acquire(ip_b).is_none(),
            "global cap (3) must reject 4th total permit"
        );

        drop(p1);
        let p4 = limiter
            .try_acquire(ip_a)
            .expect("dropping p1 must release both global and per-IP capacity");
        assert!(limiter.try_acquire(ip_b).is_none());

        drop(p2);
        drop(p3);
        drop(p4);
        assert!(
            limiter.per_ip.lock().is_empty(),
            "per-IP map must clean up zero-count entries on drop"
        );
        assert_eq!(limiter.global.available_permits(), 3);
    }

    #[tokio::test]
    async fn shutdown_signals_cancellation_and_aborts_tracked_tasks() {
        let (shutdown_tx, mut child_shutdown) = InboundShutdown::new_pair();
        let (child_done_tx, child_done_rx) = tokio::sync::oneshot::channel();
        let child_task = tokio::spawn(async move {
            child_shutdown.cancelled().await;
            assert!(child_shutdown.is_triggered());
            let _ = child_done_tx.send(());
        });

        let (tracked_dropped_tx, tracked_dropped_rx) = tokio::sync::oneshot::channel();
        struct DropSignal(Option<tokio::sync::oneshot::Sender<()>>);
        impl Drop for DropSignal {
            fn drop(&mut self) {
                if let Some(tx) = self.0.take() {
                    let _ = tx.send(());
                }
            }
        }
        let tracked_task = tokio::spawn(async move {
            let _guard = DropSignal(Some(tracked_dropped_tx));
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;

        let server = InboundServer {
            tasks: vec![tracked_task],
            shutdown_tx,
        };
        server.shutdown();

        tokio::time::timeout(Duration::from_secs(2), child_done_rx)
            .await
            .expect("child task should observe shutdown cancellation promptly")
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), tracked_dropped_rx)
            .await
            .expect("tracked listener task should be aborted promptly")
            .unwrap();
        child_task.await.unwrap();
    }
}
