//! Orthogonal adapter contracts mirroring `sing-box/adapter/`:
//! - [`StartStage`]: deterministic 3-stage lifecycle (`Initialize -> Start -> PostStart`)
//!   breaking circular dependencies between DNS, Router, Outbound, Endpoint, and Service.
//! - [`Service`] & [`ServiceManager`]: pluggable system/ecosystem service contract
//!   (`derp`, `acme`, `ssmapi`, `resolved`, etc.).

use std::collections::HashMap;
use std::sync::Arc;

/// Three-stage component startup lifecycle mirroring `sing-box` `adapter.StartStage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StartStage {
    /// Validate configuration and register tags before binding sockets or dialing.
    Initialize,
    /// Bind listening sockets, open devices, and start internal loops.
    Start,
    /// Trigger active control-plane warm-ups once routers, DNS, and outbounds are live.
    PostStart,
}

impl StartStage {
    pub const ALL: [Self; 3] = [Self::Initialize, Self::Start, Self::PostStart];
}

/// Pluggable background service contract (`services[]` in `sing-box` / `honk-box`).
#[async_trait::async_trait]
pub trait Service: Send + Sync {
    fn tag(&self) -> &str;
    fn kind(&self) -> &'static str;
    fn is_ready(&self) -> bool;

    async fn start(&self, stage: StartStage) -> anyhow::Result<()>;
    async fn close(&self) -> anyhow::Result<()>;
}

/// Manages registered [`Service`] instances with atomic 3-stage startup and rollback.
#[derive(Default)]
pub struct ServiceManager {
    order: Vec<String>,
    by_tag: HashMap<String, Arc<dyn Service>>,
}

impl ServiceManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, service: Arc<dyn Service>) -> anyhow::Result<()> {
        let tag = service.tag().to_owned();
        if tag.is_empty() {
            anyhow::bail!("service tag must not be empty");
        }
        if self.by_tag.contains_key(&tag) {
            anyhow::bail!("duplicate service tag '{tag}'");
        }
        self.order.push(tag.clone());
        self.by_tag.insert(tag, service);
        Ok(())
    }

    pub fn get(&self, tag: &str) -> Option<Arc<dyn Service>> {
        self.by_tag.get(tag).cloned()
    }

    pub fn tags(&self) -> &[String] {
        &self.order
    }

    pub fn len(&self) -> usize {
        self.order.len()
    }

    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    pub async fn start_all(&self) -> anyhow::Result<()> {
        for stage in StartStage::ALL {
            for tag in &self.order {
                let svc = &self.by_tag[tag];
                if let Err(err) = svc.start(stage).await {
                    let _ = self.close_all().await;
                    return Err(err);
                }
            }
        }
        Ok(())
    }

    pub async fn close_all(&self) -> anyhow::Result<()> {
        for tag in self.order.iter().rev() {
            if let Some(svc) = self.by_tag.get(tag) {
                let _ = svc.close().await;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    use parking_lot::Mutex;

    struct MockService {
        tag: String,
        fail_on: Option<StartStage>,
        log: Arc<Mutex<Vec<(String, &'static str)>>>,
        ready: AtomicBool,
    }

    #[async_trait::async_trait]
    impl Service for MockService {
        fn tag(&self) -> &str {
            &self.tag
        }

        fn kind(&self) -> &'static str {
            "mock"
        }

        fn is_ready(&self) -> bool {
            self.ready.load(Ordering::Acquire)
        }

        async fn start(&self, stage: StartStage) -> anyhow::Result<()> {
            let label = match stage {
                StartStage::Initialize => "init",
                StartStage::Start => "start",
                StartStage::PostStart => "post",
            };
            self.log.lock().push((self.tag.clone(), label));
            if self.fail_on == Some(stage) {
                anyhow::bail!("mock service failed at {label}");
            }
            if stage == StartStage::Start {
                self.ready.store(true, Ordering::Release);
            }
            Ok(())
        }

        async fn close(&self) -> anyhow::Result<()> {
            self.ready.store(false, Ordering::Release);
            self.log.lock().push((self.tag.clone(), "close"));
            Ok(())
        }
    }

    #[tokio::test]
    async fn service_manager_runs_stages_in_order_and_rolls_back_on_failure() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut mgr = ServiceManager::new();
        mgr.register(Arc::new(MockService {
            tag: "svc-a".into(),
            fail_on: None,
            log: Arc::clone(&log),
            ready: AtomicBool::new(false),
        }))
        .unwrap();
        mgr.register(Arc::new(MockService {
            tag: "svc-b".into(),
            fail_on: Some(StartStage::PostStart),
            log: Arc::clone(&log),
            ready: AtomicBool::new(false),
        }))
        .unwrap();

        assert!(mgr.start_all().await.is_err());
        assert!(!mgr.get("svc-a").unwrap().is_ready());
        assert!(log.lock().contains(&("svc-a".into(), "close")));
    }
}
