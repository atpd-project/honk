//! `honk-inbound`: Multi-protocol proxy server listeners built on the same
//! BoringSSL 5.2 + `quinn` stack as `honk-outbound`.

pub mod endpoint;
mod hysteria2;
mod mixed;
mod reality;
mod shadow_tls;
mod snell;
mod socks_addr;
#[cfg(target_os = "linux")]
mod splice;
mod ss;
mod ss2022;
mod trojan;
mod vless;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use honk_config::inbound::{InboundConfig, InboundType};
use honk_outbound::proxy::{AsyncReadWrite, PacketTransport};
use tokio::task::JoinHandle;
use tracing::{info, warn};

pub use endpoint::EndpointServer;

/// Target address decoded from an inbound protocol handshake.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn port(&self) -> u16 {
        match self {
            Self::Ip(addr) => addr.port(),
            Self::Domain(_, port) => *port,
        }
    }

    pub fn host_string(&self) -> String {
        match self {
            Self::Ip(addr) => addr.ip().to_string(),
            Self::Domain(host, _) => host.clone(),
        }
    }
}

/// Metadata attached to every accepted inbound connection/flow.
#[derive(Debug, Clone)]
pub struct InboundMeta {
    pub inbound_name: String,
    pub protocol: &'static str,
    pub src_addr: SocketAddr,
}

/// Bridge from `honk-inbound` listeners into `honk-core`'s `Router` & outbounds.
#[async_trait]
pub trait InboundRouter: Send + Sync + 'static {
    async fn open_tcp(
        &self,
        meta: &InboundMeta,
        target: &TargetAddr,
    ) -> io::Result<Box<dyn AsyncReadWrite>>;

    async fn open_udp(
        &self,
        meta: &InboundMeta,
        target: &TargetAddr,
    ) -> io::Result<Arc<dyn PacketTransport>>;
}

/// Manages active inbound server listeners and aborts them cleanly on drop.
pub struct InboundServer {
    tasks: Vec<JoinHandle<()>>,
}

impl InboundServer {
    pub async fn start(
        inbounds: &[InboundConfig],
        router: Arc<dyn InboundRouter>,
    ) -> anyhow::Result<Self> {
        let mut tasks = Vec::new();
        for cfg in inbounds {
            cfg.validate().map_err(anyhow::Error::msg)?;
            let listen = cfg.listen_addr().map_err(anyhow::Error::msg)?;
            let cfg = cfg.clone();
            let router = Arc::clone(&router);
            info!(
                inbound = %cfg.name,
                kind = cfg.kind.as_str(),
                %listen,
                "Starting inbound listener"
            );
            match cfg.kind {
                InboundType::Mixed => {
                    tasks.push(mixed::spawn(cfg, listen, router).await?);
                }
                InboundType::SS => {
                    if let Some(cipher) =
                        cfg.method.as_deref().and_then(ss2022::Ss2022Cipher::parse)
                    {
                        tasks.extend(ss2022::spawn(cfg, listen, cipher, router).await?);
                    } else {
                        tasks.extend(ss::spawn(cfg, listen, router).await?);
                    }
                }
                InboundType::VLess => {
                    tasks.push(vless::spawn(cfg, listen, router).await?);
                }
                InboundType::Hysteria2 => {
                    tasks.push(hysteria2::spawn(cfg, listen, router).await?);
                }
                InboundType::Trojan => {
                    tasks.push(trojan::spawn(cfg, listen, router).await?);
                }
                InboundType::Snell => {
                    tasks.push(snell::spawn(cfg, listen, router).await?);
                }
                InboundType::ShadowTls => {
                    tasks.push(shadow_tls::spawn(cfg, listen).await?);
                }
            }
        }
        Ok(Self { tasks })
    }

    pub fn shutdown(mut self) {
        for task in self.tasks.drain(..) {
            task.abort();
        }
    }
}

impl Drop for InboundServer {
    fn drop(&mut self) {
        for task in self.tasks.drain(..) {
            task.abort();
        }
    }
}

pub(crate) async fn relay_bidirectional<A, B>(a: A, b: B, label: &str)
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + 'static,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + 'static,
{
    #[cfg(target_os = "linux")]
    let (mut a, mut b) = {
        use std::any::{Any, TypeId};
        use tokio::net::TcpStream;

        if TypeId::of::<A>() == TypeId::of::<TcpStream>()
            && TypeId::of::<B>() == TypeId::of::<Box<dyn AsyncReadWrite>>()
        {
            let b_any: Box<dyn Any> = Box::new(b);
            let is_tcp = b_any
                .downcast_ref::<Box<dyn AsyncReadWrite>>()
                .is_some_and(|inner| (**inner).as_any().is::<TcpStream>());
            if is_tcp {
                let tcp_a = *(Box::new(a) as Box<dyn Any>)
                    .downcast::<TcpStream>()
                    .expect("checked TypeId");
                let boxed_b = *b_any
                    .downcast::<Box<dyn AsyncReadWrite>>()
                    .expect("checked TypeId");
                let tcp_b = *boxed_b
                    .into_any()
                    .downcast::<TcpStream>()
                    .expect("checked inner TcpStream");
                splice::relay_tcp_splice(tcp_a, tcp_b, label).await;
                return;
            }
            let b = *b_any.downcast::<B>().expect("original B");
            (a, b)
        } else {
            (a, b)
        }
    };
    #[cfg(not(target_os = "linux"))]
    let (mut a, mut b) = (a, b);

    if let Err(err) =
        tokio::io::copy_bidirectional_with_sizes(&mut a, &mut b, 256 * 1024, 256 * 1024).await
    {
        warn!(inbound = label, error = %err, "inbound TCP relay ended with error");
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
