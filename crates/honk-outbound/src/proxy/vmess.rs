//! VMess AEAD outbound handler (alterId = 0).

mod relay;
mod udp;
mod uot;

use async_trait::async_trait;
use honk_config::node::Node;
use honk_proto_vmess::{
    BodyChunks, CHUNK_MAX_LEN, CMD_MUX, CMD_UDP, GCM_TAG_LEN, Session, VmessChunkOptions,
    VmessSecurity, read_response_header, request_header_with_cmd_options,
    request_header_with_options,
};
#[cfg(test)]
use honk_proto_vmess::{
    KDF_SALT_HEADER_IV, KDF_SALT_HEADER_KEY, KDF_SALT_HEADER_LEN_IV, KDF_SALT_HEADER_LEN_KEY,
    KDF_SALT_RESP_IV, KDF_SALT_RESP_KEY, KDF_SALT_RESP_LEN_IV, KDF_SALT_RESP_LEN_KEY, kdf12, kdf16,
};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

use super::{
    AsyncReadWrite, ProbeableOutbound, ProxyStream, TcpOutbound, TunnelDialOptions,
    WarmRequirement, WarmableOutbound,
};

/// VMess AEAD proxy handler.
#[derive(Debug, Default, Clone, Copy)]
pub struct VmessHandler;

tokio::task_local! {
    pub(super) static ROUTED_CARRIER: ();
}

fn chunk_options_from_node(node: &Node) -> VmessChunkOptions {
    node.vmess()
        .map(|c| VmessChunkOptions {
            global_padding: c.global_padding,
            authenticated_length: c.authenticated_length,
        })
        .unwrap_or_default()
}

/// The terminal relay failure, surfaced after any buffered application data.
type RelayFailure = std::sync::Arc<std::sync::OnceLock<(std::io::ErrorKind, crate::SharedError)>>;

#[derive(Default)]
struct FlushFence {
    flushed: u64,
    closed: bool,
    waiter: Option<(u64, Waker)>,
}

/// The relay owns closure even when its runtime aborts it before the first poll.
struct RelayFence(Arc<parking_lot::Mutex<FlushFence>>);

impl RelayFence {
    fn advance(&self, through: u64) {
        let mut fence = self.0.lock();
        fence.flushed = through;
        if fence
            .waiter
            .as_ref()
            .is_some_and(|(end, _)| *end <= through)
            && let Some((_, wake)) = fence.waiter.take()
        {
            drop(fence);
            wake.wake();
        }
    }
}

impl Drop for RelayFence {
    fn drop(&mut self) {
        let mut fence = self.0.lock();
        fence.closed = true;
        let waiter = fence.waiter.take();
        drop(fence);
        if let Some((_, wake)) = waiter {
            wake.wake();
        }
    }
}

#[derive(Default)]
struct UotFlush {
    fence: Arc<parking_lot::Mutex<FlushFence>>,
    accepted: u64,
}

impl UotFlush {
    fn poll(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut fence = self.fence.lock();
        if self.accepted <= fence.flushed {
            return Poll::Ready(Ok(()));
        }
        if fence.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if let Some((end, wake)) = &mut fence.waiter {
            *end = self.accepted;
            wake.clone_from(cx.waker());
        } else {
            fence.waiter = Some((self.accepted, cx.waker().clone()));
        }
        Poll::Pending
    }
}

struct VmessStream {
    _relay: super::transport::RelayTask,
    inner: tokio::io::DuplexStream,
    failure: RelayFailure,
    pipe: super::transport::relay_upload::Writer,
    upload_done: super::transport::UploadEnd,
    uot_flush: Option<Box<UotFlush>>,
}

impl VmessStream {
    fn start(
        stream: Box<dyn AsyncReadWrite>,
        header_wire: Vec<u8>,
        session: Session,
    ) -> anyhow::Result<Self> {
        Self::spawn(stream, (header_wire, session), None, None)
    }

    fn spawn(
        stream: Box<dyn AsyncReadWrite>,
        request: (Vec<u8>, Session),
        uot_flush: Option<Box<UotFlush>>,
        gate: Option<oneshot::Receiver<()>>,
    ) -> anyhow::Result<Self> {
        let (inner, server) = tokio::io::duplex(65536);
        let failure = RelayFailure::default();
        let (pipe, reader) = super::transport::relay_upload::pipe();
        let (uploaded, upload_done) = super::transport::UploadEnd::channel();
        let observer = match &uot_flush {
            Some(_) => None,
            None => crate::runtime::flow_observation::current(),
        };
        let relay = vmess_relay_recorded(
            stream,
            server,
            request,
            Arc::clone(&failure),
            reader,
            uploaded,
            uot_flush
                .as_ref()
                .map(|flush| RelayFence(Arc::clone(&flush.fence))),
        );
        let relay = crate::runtime::flow_observation::scope(observer, async move {
            if let Some(gate) = gate
                && gate.await.is_err()
            {
                return;
            }
            relay.await;
        });
        Ok(Self {
            _relay: super::transport::RelayTask::spawn(relay)?,
            inner,
            failure,
            pipe,
            upload_done,
            uot_flush,
        })
    }

    fn relay_error(&self) -> Option<std::io::Error> {
        self.failure
            .get()
            .map(|(kind, message)| std::io::Error::new(*kind, message.clone()))
    }
}

/// The failure is recorded before the duplex half closes, so the owner sees it
/// on the poll that would otherwise be EOF.
async fn vmess_relay_recorded(
    server: Box<dyn AsyncReadWrite>,
    mut client: tokio::io::DuplexStream,
    request: (Vec<u8>, Session),
    failure: RelayFailure,
    pipe: super::transport::relay_upload::Reader,
    uploaded: tokio::sync::oneshot::Sender<std::io::Result<()>>,
    fence: Option<RelayFence>,
) {
    let mut uploaded = Some(uploaded);
    let mut tail = Vec::new();
    if let Err(error) = relay::run(
        server,
        &mut client,
        request,
        &pipe,
        &mut uploaded,
        &mut tail,
        fence.as_ref(),
    )
    .await
    {
        let kind = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<std::io::Error>())
            .map(std::io::Error::kind)
            .unwrap_or(std::io::ErrorKind::InvalidData);
        let _ = failure.set((
            kind,
            crate::SharedError::new(error.context("VMess relay failed")),
        ));
    }
    drop(fence);
    if let Some(uploaded) = uploaded {
        let result = match failure.get() {
            Some((kind, cause)) => Err(std::io::Error::new(*kind, cause.clone())),
            None => Ok(()),
        };
        let _ = uploaded.send(result);
    }
    drop(pipe);
    if !tail.is_empty() {
        // Shutdown can now return even if the application has yet to read.
        let _ = client.write_all(&tail).await;
    }
}

impl std::fmt::Debug for VmessStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessStream").finish_non_exhaustive()
    }
}

impl AsyncRead for VmessStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) if buf.filled().len() == before => match self.relay_error() {
                Some(error) => Poll::Ready(Err(error)),
                None => Poll::Ready(Ok(())),
            },
            Poll::Ready(Err(error)) => Poll::Ready(Err(self.relay_error().unwrap_or(error))),
            other => other,
        }
    }
}

impl AsyncWrite for VmessStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let inner = &mut this.inner;
        match this
            .pipe
            .poll_write(cx, |cx| Pin::new(inner).poll_write(cx, buf))
        {
            Poll::Ready(Ok(n)) => {
                if let Some(flush) = &mut this.uot_flush {
                    flush.accepted += n as u64;
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(this.relay_error().unwrap_or(error))),
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if let Some(flush) = &mut self.uot_flush {
            return flush
                .poll(cx)
                .map_err(|error| self.relay_error().unwrap_or(error));
        }
        if std::task::ready!(self.pipe.poll_flush(cx)).is_err() {
            std::task::ready!(self.upload_done.poll(cx))
                .map_err(|error| self.relay_error().unwrap_or(error))?;
            return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(self.relay_error().unwrap_or(error))),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        std::task::ready!(Pin::new(&mut self.inner).poll_shutdown(cx))?;
        self.upload_done
            .poll(cx)
            .map_err(|error| self.relay_error().unwrap_or(error))
    }
}

impl VmessHandler {
    pub fn new() -> Self {
        Self
    }

    #[cfg(test)]
    fn derive_cmd_key(uuid: &[u8]) -> [u8; 16] {
        honk_proto_vmess::derive_cmd_key(uuid)
    }

    #[cfg(test)]
    fn build_header_plain_with_cmd(
        session: &Session,
        command: u8,
        padding_len: u8,
        padding: &[u8],
        target: Option<SocketAddr>,
        target_domain: Option<&str>,
    ) -> anyhow::Result<Vec<u8>> {
        honk_proto_vmess::build_header_plain_with_cmd(
            session,
            command,
            padding_len,
            padding,
            target,
            target_domain,
        )
    }

    #[cfg(test)]
    fn seal_aad(key: &[u8; 16], nonce: &[u8; 12], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        honk_proto_vmess::seal_aad(key, nonce, plaintext, aad)
    }

    #[cfg(test)]
    fn open_aad(
        key: &[u8; 16],
        nonce: &[u8; 12],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, aes_gcm::aead::Error> {
        honk_proto_vmess::open_aad(key, nonce, ciphertext, aad)
    }

    fn request_header_with_options(
        uuid_bytes: &[u8],
        target: SocketAddr,
        target_domain: Option<&str>,
        security: VmessSecurity,
        ambiguous_header_io: bool,
        options: VmessChunkOptions,
    ) -> anyhow::Result<(Vec<u8>, Session)> {
        request_header_with_options(
            uuid_bytes,
            target,
            target_domain,
            security,
            ambiguous_header_io,
            options,
        )
    }

    fn request_header_with_cmd_options(
        uuid_bytes: &[u8],
        command: u8,
        target: Option<SocketAddr>,
        target_domain: Option<&str>,
        security: VmessSecurity,
        ambiguous_header_io: bool,
        options: VmessChunkOptions,
    ) -> anyhow::Result<(Vec<u8>, Session)> {
        request_header_with_cmd_options(
            uuid_bytes,
            command,
            target,
            target_domain,
            security,
            ambiguous_header_io,
            options,
        )
    }

    #[cfg(test)]
    fn perform_handshake(
        uuid_bytes: &[u8],
        stream: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        target_domain: Option<&str>,
        ambiguous_header_io: bool,
    ) -> anyhow::Result<ProxyStream> {
        Self::perform_handshake_with_security(
            uuid_bytes,
            stream,
            target,
            target_domain,
            VmessSecurity::Aes128Gcm,
            ambiguous_header_io,
        )
    }

    #[cfg(test)]
    fn perform_handshake_with_security(
        uuid_bytes: &[u8],
        stream: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        target_domain: Option<&str>,
        security: VmessSecurity,
        ambiguous_header_io: bool,
    ) -> anyhow::Result<ProxyStream> {
        Self::perform_handshake_with_options(
            uuid_bytes,
            stream,
            target,
            target_domain,
            security,
            ambiguous_header_io,
            VmessChunkOptions::default(),
        )
    }

    fn perform_handshake_with_options(
        uuid_bytes: &[u8],
        stream: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        target_domain: Option<&str>,
        security: VmessSecurity,
        ambiguous_header_io: bool,
        options: VmessChunkOptions,
    ) -> anyhow::Result<ProxyStream> {
        let (header_wire, session) = Self::request_header_with_options(
            uuid_bytes,
            target,
            target_domain,
            security,
            ambiguous_header_io,
            options,
        )?;

        Ok(ProxyStream {
            stream: Box::new(VmessStream::start(stream, header_wire, session)?),
            target_addr: target,
            target_domain: target_domain.map(|s| s.to_string()),
        })
    }

    pub(super) async fn dial_mux_carrier(
        runtime: Arc<crate::runtime::NodeRuntime>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
        let (mux_addr, mux_domain) = super::mux::physical_target();
        let (uuid, security) = uuid_and_security(&runtime.node)?;
        let options = chunk_options_from_node(&runtime.node);
        let stream =
            super::transport::wrap_transport_runtime(&runtime, None, connect_timeout).await?;
        let proxy = Self::perform_handshake_with_options(
            uuid.as_bytes(),
            stream,
            mux_addr,
            Some(mux_domain),
            security,
            false,
            options,
        )?;
        Ok(proxy.stream)
    }
}

fn uuid_and_security(node: &Node) -> anyhow::Result<(uuid::Uuid, VmessSecurity)> {
    let config = node.vmess().unwrap();
    let uuid = uuid::Uuid::parse_str(config.uuid.as_deref().unwrap_or(""))
        .map_err(|error| anyhow::anyhow!("invalid VMess UUID: {}", error))?;
    let security = VmessSecurity::resolve(config.encryption.as_deref())?;
    Ok((uuid, security))
}

#[async_trait]
impl TcpOutbound for VmessHandler {
    async fn dial(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<ProxyStream> {
        if node.vmess().unwrap().multiplex.enabled {
            let domain = target_domain.map(str::to_owned);
            return super::mux::dial_cold_tcp(
                node,
                target,
                target_domain,
                connect_timeout,
                move |rt, target, _, timeout| {
                    let domain = domain.clone();
                    Box::pin(async move {
                        rt.mux
                            .as_ref()
                            .unwrap()
                            .dial_tcp(
                                &rt,
                                target,
                                domain.as_deref(),
                                timeout,
                                Self::dial_mux_carrier,
                            )
                            .await
                    })
                },
            )
            .await;
        }
        let (uuid, security) = uuid_and_security(node)?;
        let options = chunk_options_from_node(node);

        let stream = super::transport::wrap_transport(node, None, connect_timeout).await?;
        Self::perform_handshake_with_options(
            uuid.as_bytes(),
            stream,
            target,
            target_domain,
            security,
            false,
            options,
        )
    }

    async fn dial_with_tcp(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        tcp: TcpStream,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<ProxyStream> {
        anyhow::ensure!(
            !node.vmess().unwrap().multiplex.enabled,
            "VMess multiplex cannot reuse supplied raw TCP"
        );
        let (uuid, security) = uuid_and_security(node)?;
        let options = chunk_options_from_node(node);

        let stream = super::transport::wrap_transport(node, Some(tcp), connect_timeout).await?;
        Self::perform_handshake_with_options(
            uuid.as_bytes(),
            stream,
            target,
            target_domain,
            security,
            false,
            options,
        )
    }

    async fn dial_runtime(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<ProxyStream> {
        if let Some(mux) = &runtime.mux {
            return mux
                .dial_tcp(
                    &runtime,
                    target,
                    target_domain,
                    connect_timeout,
                    Self::dial_mux_carrier,
                )
                .await;
        }
        let (uuid, security) = uuid_and_security(&runtime.node)?;
        let chunk_options = chunk_options_from_node(&runtime.node);
        let stream =
            super::transport::wrap_transport_runtime(&runtime, None, connect_timeout).await?;
        Self::perform_handshake_with_options(
            uuid.as_bytes(),
            stream,
            target,
            target_domain,
            security,
            false,
            chunk_options,
        )
    }

    async fn dial_over(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        target_domain: Option<&str>,
        options: TunnelDialOptions,
    ) -> anyhow::Result<ProxyStream> {
        let (uuid, security) = uuid_and_security(&runtime.node)?;
        let chunk_options = chunk_options_from_node(&runtime.node);
        let stream = super::transport::wrap_tunnel(&runtime.node, carrier, options).await?;
        // Capture the route context before spawning the relay that reads the header.
        let ambiguous_header_io = ROUTED_CARRIER.try_with(|_| ()).is_ok();
        Self::perform_handshake_with_options(
            uuid.as_bytes(),
            stream,
            target,
            target_domain,
            security,
            ambiguous_header_io,
            chunk_options,
        )
    }
}

#[async_trait]
impl WarmableOutbound for VmessHandler {
    async fn warm(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        connect_timeout: std::time::Duration,
        _requirement: WarmRequirement,
    ) -> anyhow::Result<()> {
        if let Some(mux) = &runtime.mux {
            return mux
                .warm(&runtime, connect_timeout, Self::dial_mux_carrier)
                .await;
        }
        super::transport::xhttp::XhttpRuntime::warm(&runtime, connect_timeout).await
    }
}

#[async_trait]
impl ProbeableOutbound for VmessHandler {}

#[cfg(test)]
pub(super) mod test_support;

#[cfg(test)]
mod tests;
