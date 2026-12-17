//! Tailscale / Headscale mesh endpoint implementing [`crate::Endpoint`].

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use honk_adapter::InboundRouter;
use honk_config::endpoint::EndpointType;
use honk_config::tailscale::TailscaleConfig;
use honk_outbound::proxy::{PacketTransport, ProxyStream};
use honk_tailscale::engine::TailscaleHandle;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::bridge::NetstackPacketTransport;
use crate::{Endpoint, EndpointStartStage};

struct TailscaleStream(Mutex<Box<dyn honk_tailscale::transport::AsyncReadWrite>>);

impl fmt::Debug for TailscaleStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TailscaleStream").finish_non_exhaustive()
    }
}

impl AsyncRead for TailscaleStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(self.get_mut().0.get_mut().as_mut()).poll_read(cx, buf)
    }
}

impl AsyncWrite for TailscaleStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.get_mut().0.get_mut().as_mut()).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.get_mut().0.get_mut().as_mut()).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.get_mut().0.get_mut().as_mut()).poll_shutdown(cx)
    }
}

/// Tailscale mesh endpoint registered in [`crate::EndpointManager`].
///
/// Wraps a live [`TailscaleHandle`] once started/attached so Tailscale participates
/// in the exact same outbound & lifecycle contract as `WireGuardEndpoint` and
/// `MasqueEndpoint`.
pub struct TailscaleEndpoint {
    cfg: TailscaleConfig,
    handle: Mutex<Option<TailscaleHandle>>,
    started: AtomicBool,
}

impl TailscaleEndpoint {
    pub fn new(cfg: TailscaleConfig) -> Self {
        Self {
            cfg,
            handle: Mutex::new(None),
            started: AtomicBool::new(false),
        }
    }

    /// Attach a running [`TailscaleHandle`] (e.g. from `honk-core`'s Tailscale supervisor).
    pub fn attach_handle(&self, handle: TailscaleHandle) {
        *self.handle.lock() = Some(handle);
        self.started.store(true, Ordering::Release);
    }

    fn active_handle(&self) -> anyhow::Result<TailscaleHandle> {
        self.handle.lock().clone().ok_or_else(|| {
            anyhow::anyhow!(
                "tailscale endpoint '{}' has no active TailscaleHandle",
                self.cfg.name
            )
        })
    }
}

#[async_trait::async_trait]
impl Endpoint for TailscaleEndpoint {
    fn tag(&self) -> &str {
        &self.cfg.name
    }

    fn kind(&self) -> EndpointType {
        EndpointType::Tailscale
    }

    fn is_ready(&self) -> bool {
        self.started.load(Ordering::Acquire)
            && self.handle.lock().as_ref().is_some_and(|h| h.is_ready())
    }

    async fn start(
        &self,
        stage: EndpointStartStage,
        _router: Arc<dyn InboundRouter>,
    ) -> anyhow::Result<()> {
        match stage {
            EndpointStartStage::Initialize => {
                if self.cfg.name.trim().is_empty() {
                    anyhow::bail!("endpoint name must not be empty");
                }
                Ok(())
            }
            EndpointStartStage::Start => {
                self.started.store(true, Ordering::Release);
                Ok(())
            }
            EndpointStartStage::PostStart | EndpointStartStage::Started => Ok(()),
        }
    }

    async fn close(&self) -> anyhow::Result<()> {
        self.started.store(false, Ordering::Release);
        let handle = self.handle.lock().take();
        if let Some(handle) = handle {
            handle.shutdown().await;
        }
        Ok(())
    }

    async fn dial_tcp(
        &self,
        target: SocketAddr,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        let handle = self.active_handle()?;
        let stream = handle.dial_tcp(target, connect_timeout).await?;
        Ok(ProxyStream {
            stream: Box::new(TailscaleStream(Mutex::new(stream))),
            target_addr: target,
            target_domain: None,
        })
    }

    async fn dial_udp(&self, target: SocketAddr) -> anyhow::Result<Arc<dyn PacketTransport>> {
        let handle = self.active_handle()?;
        let sock = handle.open_udp(target).await?;
        Ok(Arc::new(NetstackPacketTransport::new(sock)))
    }
}
