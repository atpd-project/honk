//! Local DNS stub responder service (`services[type="resolved"]`).
//!
//! Binds a local UDP DNS listener (e.g. `127.0.0.53:53`) and answers queries
//! through `honk-core`'s DNS transport layer.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use honk_adapter::{Service, StartStage};
use parking_lot::Mutex;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tracing::{debug, info};

/// Local `systemd-resolved`-compatible UDP DNS responder implementing [`Service`].
pub struct ResolvedService {
    tag: String,
    listen: String,
    ready: Arc<AtomicBool>,
    bound_addr: Arc<Mutex<Option<SocketAddr>>>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl ResolvedService {
    pub fn new(tag: impl Into<String>, listen: Option<String>) -> Self {
        Self {
            tag: tag.into(),
            listen: listen.unwrap_or_else(|| "127.0.0.53:53".to_owned()),
            ready: Arc::new(AtomicBool::new(false)),
            bound_addr: Arc::new(Mutex::new(None)),
            task: Mutex::new(None),
        }
    }

    pub fn bound_addr(&self) -> Option<SocketAddr> {
        *self.bound_addr.lock()
    }
}

#[async_trait]
impl Service for ResolvedService {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "resolved"
    }

    fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    async fn start(&self, stage: StartStage) -> anyhow::Result<()> {
        match stage {
            StartStage::Initialize => {
                let _: SocketAddr = self.listen.parse().map_err(|_| {
                    anyhow::anyhow!("resolved '{}': invalid listen '{}'", self.tag, self.listen)
                })?;
                Ok(())
            }
            StartStage::Start => {
                let sock = Arc::new(UdpSocket::bind(&self.listen).await?);
                let local = sock.local_addr()?;
                *self.bound_addr.lock() = Some(local);
                info!(service = %self.tag, %local, "resolved DNS responder listening");

                let tag = self.tag.clone();
                let handle = tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    loop {
                        let (n, peer) = match sock.recv_from(&mut buf).await {
                            Ok(pair) => pair,
                            Err(err) => {
                                debug!(service = %tag, error = %err, "resolved recv error");
                                continue;
                            }
                        };
                        let query = buf[..n].to_vec();
                        let sock = Arc::clone(&sock);
                        tokio::spawn(async move {
                            if let Ok(resp) = crate::dns::transport::special::query_local(
                                &query,
                                Duration::from_secs(3),
                            )
                            .await
                            {
                                let _ = sock.send_to(&resp, peer).await;
                            }
                        });
                    }
                });
                *self.task.lock() = Some(handle);
                self.ready.store(true, Ordering::Release);
                Ok(())
            }
            StartStage::PostStart | StartStage::Started => Ok(()),
        }
    }

    async fn close(&self) -> anyhow::Result<()> {
        self.ready.store(false, Ordering::Release);
        if let Some(handle) = self.task.lock().take() {
            handle.abort();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn resolved_service_answers_localhost_udp_query() {
        let svc = ResolvedService::new("resolved-test", Some("127.0.0.1:0".into()));
        for stage in StartStage::ALL {
            svc.start(stage).await.unwrap();
        }
        let addr = svc.bound_addr().unwrap();

        let mut query = Vec::new();
        query.extend_from_slice(&0x55AAu16.to_be_bytes());
        query.extend_from_slice(&0x0100u16.to_be_bytes());
        query.extend_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&[0u8; 6]);
        query.push(9);
        query.extend_from_slice(b"localhost");
        query.push(0);
        query.extend_from_slice(&1u16.to_be_bytes()); // A
        query.extend_from_slice(&1u16.to_be_bytes()); // IN

        let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli.send_to(&query, addr).await.unwrap();
        let mut resp = [0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), cli.recv_from(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert!(n >= 12);
        assert_eq!(&resp[0..2], &[0x55, 0xAA]);
        assert_eq!(resp[3] & 0x0f, 0);

        svc.close().await.unwrap();
    }
}
