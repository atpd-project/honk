use super::super::{MaybeTls, maybe_tls_wrap_concrete};
use super::preparation::PreparationState;
use super::request::{RequestTemplate, ResolvedMode, sample};
use super::session::{
    CarrierSettings, connect_h1_with_settings, connect_h2_with_settings, connect_h3_with_settings,
};
use super::stream::{Flow, FlowPermit, FlushBarriers, XhttpStream};
use super::upload::{
    RequestContext, Upload, UploadLane, UploadRequest, carrier_closed, packet_upload,
    streaming_upload,
};
use super::{MAX_CARRIERS, MAX_REQUESTS, STREAM_WRITE, XhttpHost, XhttpPreparation, XhttpSession};
use crate::session::{OpenError, SessionPermit, SessionPool, SessionPoolConfig};
use bytes::Bytes;
use futures_util::FutureExt;
use honk_adapter::{AsyncReadWrite, PacketRejection, RuntimeOwnedIo};
use honk_config::node::Node;
use parking_lot::Mutex;
use std::{future::Future, io, net::SocketAddr, pin::Pin, sync::Arc, time::Duration};
use tokio::{
    net::TcpStream,
    sync::{Notify, Semaphore},
    time::Instant,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Phase {
    Running,
    Retired,
    ShuttingDown,
}

#[derive(Debug)]
pub(super) struct Lifecycle {
    pub(super) phase: Phase,
    warm_retained: bool,
}

impl Lifecycle {
    pub(super) fn is_retired(&self) -> bool {
        self.phase != Phase::Running
    }
}

type SharedTemplate = Arc<Result<RequestTemplate, crate::SharedError>>;

/// One endpoint: its dial node, carriers and request shape.
#[derive(Debug, Clone)]
pub struct Peer {
    pub node: Arc<Node>,
    pub pool: Arc<SessionPool<XhttpSession>>,
    template: SharedTemplate,
}

fn pool_config_for(node: &Node) -> SessionPoolConfig {
    let xmux = node
        .transport()
        .and_then(|t| t.xhttp.as_ref())
        .and_then(|x| x.xmux.as_ref());
    let max_sessions = xmux
        .filter(|x| x.max_connections.max > 0)
        .map_or(MAX_CARRIERS, |x| sample(x.max_connections).max(1) as usize);
    let max_streams_per_session = if uses_h1_explicit(node) {
        1
    } else {
        xmux.filter(|x| x.max_concurrency.max > 0)
            .map_or(MAX_REQUESTS, |x| {
                (sample(x.max_concurrency) as usize).clamp(1, MAX_REQUESTS)
            })
    };
    let max_session_age = xmux
        .filter(|x| x.h_max_reusable_secs.max > 0)
        .map(|x| Duration::from_secs(u64::from(sample(x.h_max_reusable_secs).max(1))));
    SessionPoolConfig {
        max_sessions,
        max_streams_per_session,
        max_session_age,
        ..SessionPoolConfig::default()
    }
}

fn carrier_settings_for(node: &Node) -> CarrierSettings {
    let Some(xmux) = node
        .transport()
        .and_then(|t| t.xhttp.as_ref())
        .and_then(|x| x.xmux.as_ref())
    else {
        return CarrierSettings::default();
    };
    let mut cap: Option<usize> = None;
    for range in [xmux.c_max_reuse_times, xmux.h_max_request_times] {
        if range.max > 0 {
            let sampled = sample(range).max(1) as usize;
            cap = Some(cap.map_or(sampled, |prev| prev.min(sampled)));
        }
    }
    let keep_alive_period = (xmux.h_keep_alive_period > 0)
        .then(|| Duration::from_secs(xmux.h_keep_alive_period as u64));
    CarrierSettings {
        max_requests: cap,
        keep_alive_period,
    }
}

fn uses_h1_explicit(node: &Node) -> bool {
    node.tls()
        .is_some_and(|tls| !tls.alpn.is_empty() && tls.alpn.iter().all(|a| a == "http/1.1"))
}

fn uses_h3(node: &Node) -> bool {
    node.is_xhttp()
        && node
            .tls()
            .is_some_and(|tls| tls.enabled && !tls.has_reality_fields() && tls.alpn == ["h3"])
}

async fn connect_quic_for_xhttp(
    node: &Node,
    carrier_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    settings: CarrierSettings,
    timeout: Duration,
) -> anyhow::Result<Arc<XhttpSession>> {
    let resolved = crate::bootstrap::resolve(node.host()).await?;
    let addrs: Vec<SocketAddr> = resolved
        .into_iter()
        .map(|ip| SocketAddr::new(ip, node.port))
        .collect();
    if addrs.is_empty() {
        anyhow::bail!(
            "resolve {}:{} produced no addresses",
            node.host(),
            node.port
        );
    }
    let server_name = node.tls_server_name();
    let config = crate::quic::client_config(
        node,
        &[b"h3"],
        crate::quic::QuicClientOptions {
            keep_alive: settings.keep_alive_period,
            ..Default::default()
        },
    )
    .await?;
    let dialer = crate::dialer::OutboundDialer::from_node(node, timeout);
    let (conn, endpoint) = crate::address_race::race_resolved_addrs(&addrs, |server_addr| {
        let config = config.clone();
        let server_name = server_name.clone();
        let dialer = dialer.clone();
        async move {
            let endpoint = crate::tasks::new_owned_quic_endpoint(|| {
                dialer.quic_endpoint(server_addr.is_ipv6(), 1252)
            })?;
            let connecting = endpoint.connect_with(config, server_addr, &server_name)?;
            let conn = tokio::time::timeout(timeout, connecting)
                .await
                .map_err(|_| {
                    anyhow::Error::new(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "XHTTP H3 QUIC connect timeout",
                    ))
                })??;
            Ok::<_, anyhow::Error>((conn, endpoint))
        }
    })
    .await
    .ok_or_else(|| {
        anyhow::anyhow!(
            "resolve {}:{} produced no addresses",
            node.host(),
            node.port
        )
    })??;
    connect_h3_with_settings(conn, endpoint, carrier_permit, settings).await
}

impl Peer {
    fn new(node: Node) -> Self {
        let pool_config = pool_config_for(&node);
        Self {
            template: Arc::new(RequestTemplate::new(&node).map_err(crate::SharedError::new)),
            node: Arc::new(node),
            pool: Arc::new(SessionPool::new(pool_config)),
        }
    }

    pub fn template(&self) -> anyhow::Result<&RequestTemplate> {
        self.template
            .as_ref()
            .as_ref()
            .map_err(|error| anyhow::Error::new(error.clone()))
    }

    pub(super) async fn reserve(
        &self,
        runtime: &Arc<dyn XhttpHost>,
        tcp: Arc<Mutex<Option<TcpStream>>>,
        timeout: Duration,
    ) -> anyhow::Result<(Arc<XhttpSession>, SessionPermit<XhttpSession>)> {
        let runtime = Arc::clone(runtime);
        let node = Arc::clone(&self.node);
        let admission = self
            .pool
            .dial_admission()
            .unwrap_or_else(crate::admission::capture_dial_admission);
        admission
            .scope(self.pool.open_with(
                move || XhttpRuntime::dial(runtime, node, tcp, timeout),
                |session, permit| std::future::ready(Ok::<_, OpenError>((session, permit))),
            ))
            .await
    }
}

async fn scope_tasks<T, F>(host: &dyn XhttpHost, future: F) -> anyhow::Result<T>
where
    F: Future<Output = anyhow::Result<T>>,
{
    #[cfg(feature = "owned-tasks")]
    {
        match host.task_owner() {
            Some(owner) => owner.scope(future).await,
            None => crate::tasks::scope_owner(None, future).await,
        }
    }
    #[cfg(not(feature = "owned-tasks"))]
    {
        let _ = host;
        future.await
    }
}

#[derive(Debug)]
pub struct XhttpRuntime {
    /// Upload carriers, and GET carriers too without a download peer.
    pub upload: Peer,
    download: Option<Peer>,
    // Leave room for uploads: GET-only packet flows cannot consume every request slot.
    flows: Arc<Semaphore>,
    admission: tokio::sync::Mutex<()>,
    pub(super) lifecycle: Mutex<Lifecycle>,
    pub(super) lifecycle_changed: Notify,
}

fn packet_flush_barriers(node: &Node) -> FlushBarriers {
    // Setup + first application flush; Encryption's handshake needs an extra barrier.
    // Keep that extra barrier on resumed 0-RTT to avoid depending on mutable ticket state.
    FlushBarriers {
        remaining: 2 + u8::from(node.vless().is_some_and(|vless| vless.is_encrypted())),
        settled_prefix: 0,
    }
}

impl XhttpRuntime {
    pub fn new(node: &Node) -> Option<Arc<Self>> {
        node.is_xhttp()
            .then(|| Self::with_download(node, node.xhttp_download_view()))
    }

    pub fn with_download(node: &Node, download: Option<Node>) -> Arc<Self> {
        Arc::new(Self {
            upload: Peer::new(node.clone()),
            download: download.map(Peer::new),
            flows: Arc::new(Semaphore::new(MAX_REQUESTS)),
            admission: tokio::sync::Mutex::new(()),
            lifecycle: Mutex::new(Lifecycle {
                phase: Phase::Running,
                warm_retained: false,
            }),
            lifecycle_changed: Notify::new(),
        })
    }

    fn peers(&self) -> impl Iterator<Item = &Peer> {
        std::iter::once(&self.upload).chain(self.download.as_ref())
    }

    pub fn pools(&self) -> impl Iterator<Item = &Arc<SessionPool<XhttpSession>>> {
        self.peers().map(|peer| &peer.pool)
    }

    pub fn set_dial_admission(&self, admission: crate::admission::CapturedDialAdmission) {
        let lifecycle = self.lifecycle.lock();
        if !lifecycle.is_retired() {
            for pool in self.pools() {
                pool.set_dial_admission(admission.clone());
            }
        }
    }

    pub fn retire(&self) {
        let mut lifecycle = self.lifecycle.lock();
        if lifecycle.phase == Phase::Running {
            lifecycle.phase = Phase::Retired;
        }
        for pool in self.pools() {
            pool.clear_dial_admission();
        }
        self.lifecycle_changed.notify_waiters();
        self.finish_retirement_locked(&lifecycle);
    }

    pub fn shutdown(&self) {
        let mut lifecycle = self.lifecycle.lock();
        lifecycle.phase = Phase::ShuttingDown;
        self.lifecycle_changed.notify_waiters();
        for pool in self.pools() {
            pool.shutdown();
        }
    }

    pub fn set_warm_retained(&self, retained: bool) {
        let mut lifecycle = self.lifecycle.lock();
        lifecycle.warm_retained = retained;
        if retained || self.flows.available_permits() == MAX_REQUESTS {
            for pool in self.pools() {
                pool.set_warm_retained(retained);
            }
        }
    }

    pub(super) fn is_retired(&self) -> bool {
        self.lifecycle.lock().is_retired()
    }

    pub(super) fn finish_retirement(&self) {
        self.finish_retirement_locked(&self.lifecycle.lock());
    }

    fn finish_retirement_locked(&self, lifecycle: &Lifecycle) {
        if self.flows.available_permits() != MAX_REQUESTS {
            return;
        }
        for pool in self.pools() {
            if lifecycle.is_retired() {
                pool.retire();
            } else {
                pool.set_warm_retained(lifecycle.warm_retained);
            }
        }
    }

    pub(super) fn dial(
        runtime: Arc<dyn XhttpHost>,
        node: Arc<Node>,
        tcp: Arc<Mutex<Option<TcpStream>>>,
        timeout: Duration,
    ) -> Pin<Box<impl Future<Output = anyhow::Result<Arc<XhttpSession>>> + Send>> {
        // TLS/ECH setup otherwise copies a large future through each generic pool frame.
        Box::pin(async move {
            let quality = runtime.transport_quality();
            let scope = crate::admission::capture_dial_scope().physical_setup();
            let feedback = scope.clone();
            let deadline = Instant::now() + timeout * 3;
            let setup = scope.scope(quality.scope(async move {
                let permit = runtime.acquire_carrier_permit()?;
                let retainer = runtime.error_retainer();
                let settings = carrier_settings_for(&node);
                if uses_h3(&node) {
                    return connect_quic_for_xhttp(&node, permit, settings, timeout).await;
                }
                let tcp = tcp.lock().take();
                let (stream, use_h1): (Box<dyn AsyncReadWrite>, bool) =
                    match maybe_tls_wrap_concrete(&node, tcp, timeout, retainer).await? {
                        MaybeTls::Tls(tls_stream) => {
                            let use_h1 = match tls_stream.ssl().selected_alpn_protocol() {
                                Some(b"http/1.1") => true,
                                Some(_) => false,
                                None => uses_h1_explicit(&node),
                            };
                            (
                                Box::new(crate::tls::TlsBatchStream::new(tls_stream)),
                                use_h1,
                            )
                        }
                        MaybeTls::Plain(tcp) => (tcp, uses_h1_explicit(&node)),
                    };
                let stream: Box<dyn AsyncReadWrite> = match permit {
                    Some(permit) => Box::new(RuntimeOwnedIo {
                        inner: stream,
                        _owner: permit,
                    }),
                    None => stream,
                };
                if use_h1 {
                    connect_h1_with_settings(stream, settings).await
                } else {
                    connect_h2_with_settings(stream, settings).await
                }
            }));
            tokio::pin!(setup);
            tokio::select! {
                biased;
                result = &mut setup => result,
                _ = tokio::time::sleep_until(deadline) => {
                    // Snapshot before dropping setup removes its physical-admission waiter.
                    if feedback.is_waiting_for_admission() {
                        Err(anyhow::Error::new(PacketRejection::Capacity))
                    } else {
                        Err(io::Error::new(io::ErrorKind::TimedOut, "XHTTP carrier setup timeout").into())
                    }
                }
            }
        })
    }

    pub async fn warm<H: XhttpHost>(
        &self,
        runtime: &Arc<H>,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let host: Arc<dyn XhttpHost> = Arc::<H>::clone(runtime);
        anyhow::ensure!(!self.is_retired(), "XHTTP runtime retired");
        for peer in self.peers() {
            let dial_runtime = Arc::clone(&host);
            let node = Arc::clone(&peer.node);
            scope_tasks(
                host.as_ref(),
                peer.pool
                    .offer(move || {
                        Self::dial(dial_runtime, node, Arc::new(Mutex::new(None)), timeout)
                    })
                    .boxed(),
            )
            .await?;
        }
        Ok(())
    }

    pub(super) async fn retired(&self) {
        loop {
            let changed = self.lifecycle_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.is_retired() {
                return;
            }
            changed.await;
        }
    }

    pub async fn prepare<H: XhttpHost>(
        self: &Arc<Self>,
        runtime: &Arc<H>,
        tcp: Option<TcpStream>,
        timeout: Duration,
    ) -> anyhow::Result<(Box<dyn AsyncReadWrite>, XhttpPreparation)> {
        let host: Arc<dyn XhttpHost> = Arc::<H>::clone(runtime);
        let state = PreparationState::new(Arc::clone(self), self.upload.clone());
        let download = self
            .download
            .as_ref()
            .map(|download| PreparationState::new(Arc::clone(self), download.clone()));
        let preparation = XhttpPreparation::new(
            Arc::clone(self),
            download
                .iter()
                .map(Arc::clone)
                .chain([Arc::clone(&state)])
                .collect(),
        );
        let stream = scope_tasks(
            host.as_ref(),
            async {
                tokio::select! {
                    result = self.open_inner(&host, tcp, timeout, state, download) => result,
                    _ = self.retired() => anyhow::bail!("XHTTP runtime retired"),
                }
            }
            .boxed(),
        )
        .await?;
        Ok((stream, preparation))
    }

    pub(super) async fn open_inner(
        self: &Arc<Self>,
        runtime: &Arc<dyn XhttpHost>,
        tcp: Option<TcpStream>,
        timeout: Duration,
        preparation: Arc<PreparationState>,
        download_preparation: Option<Arc<PreparationState>>,
    ) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
        // GET plus its reserved upload lane are one logical admission unit.
        let admission_guard = self.admission.lock().await;
        anyhow::ensure!(!self.is_retired(), "XHTTP runtime retired");
        let flow_permit = Arc::clone(&self.flows)
            .try_acquire_owned()
            .map_err(|_| anyhow::Error::new(PacketRejection::Capacity))?;
        let flow_permit = FlowPermit {
            permit: Some(flow_permit),
            transport: Arc::clone(self),
        };
        let template = self.upload.template()?;
        let session = match template.mode {
            ResolvedMode::StreamOne => String::new(),
            ResolvedMode::PacketUp | ResolvedMode::StreamUp => uuid::Uuid::new_v4().to_string(),
        };
        let tcp = Arc::new(Mutex::new(tcp));
        let context = RequestContext {
            runtime,
            tcp: Arc::clone(&tcp),
            timeout,
            preparation: &preparation,
        };
        // The GET template and carriers come from one peer. A supplied socket reaches the upload
        // endpoint, so the download peer dials its own.
        let (get_preparation, get_tcp) = match &download_preparation {
            Some(download) => (download, Arc::new(Mutex::new(None))),
            None => (&preparation, Arc::clone(&tcp)),
        };
        let get = get_preparation.peer.template()?;
        let get_context = RequestContext {
            runtime,
            tcp: get_tcp,
            timeout,
            preparation: get_preparation,
        };
        let (download, upload) = match template.mode {
            ResolvedMode::StreamOne => {
                let request = context
                    .request_with_retry(template.request(&session, None, true, None)?, false, None)
                    .await?;
                Upload::stream_one(request)
            }
            ResolvedMode::StreamUp => {
                let download = get_context
                    .request_with_retry(get.request(&session, None, false, None)?, true, None)
                    .await?;
                let download = Upload::download(download);
                let upload = context
                    .request_with_retry(template.request(&session, None, true, None)?, false, None)
                    .await?;
                (
                    download,
                    Upload::Streaming(UploadRequest::from_request(upload)),
                )
            }
            ResolvedMode::PacketUp => {
                let download = get_context
                    .request_with_retry(get.request(&session, None, false, None)?, true, None)
                    .await?;
                let download = Upload::download(download);
                // Reserve alongside GET so one-request peers cannot strand the upload.
                let (session, permit) = preparation
                    .reserve_dyn(runtime, Arc::clone(&tcp), timeout)
                    .await?;
                (download, Upload::Packet(UploadLane::new(session, permit)))
            }
        };
        anyhow::ensure!(!self.is_retired(), "XHTTP runtime retired");
        drop(admission_guard);
        let limit = match template.mode {
            ResolvedMode::PacketUp => sample(template.post_bytes) as usize,
            ResolvedMode::StreamUp | ResolvedMode::StreamOne => STREAM_WRITE,
        };
        let flow = Flow::new(limit);
        let driver_flow = Arc::clone(&flow);
        let runtime_owner = Arc::clone(runtime);
        // Unpublished runtimes have no pool-bound owner to supply replacement admission.
        let admission = crate::admission::capture_dial_admission();
        let download_session = Arc::clone(&download.session);
        let driver = crate::tasks::spawn_owned(admission.scope(async move {
            let upload = async {
                match upload {
                    Upload::Streaming(upload) => {
                        streaming_upload(upload, Arc::clone(&driver_flow)).await
                    }
                    Upload::Packet(lane) => {
                        packet_upload(
                            runtime_owner,
                            tcp,
                            timeout,
                            session,
                            Arc::clone(&driver_flow),
                            lane,
                            preparation,
                        )
                        .await
                    }
                }
            };
            let result = tokio::select! {
                result = upload => result,
                error = carrier_closed(download_session) => Err(error),
            };
            if let Err(error) = result {
                driver_flow.fail(error);
            }
        }))
        .ok_or(PacketRejection::Cancelled)?;
        Ok(Box::new(XhttpStream {
            download,
            flow,
            packet_flush_barriers: (template.mode == ResolvedMode::PacketUp)
                .then(|| packet_flush_barriers(&self.upload.node)),
            driver,
            _runtime: Arc::clone(runtime),
            _flow_permit: flow_permit,
            read_result: None,
            payload: Bytes::new(),
        }))
    }
}

impl Drop for XhttpRuntime {
    fn drop(&mut self) {
        for pool in self.pools() {
            pool.shutdown();
        }
    }
}
