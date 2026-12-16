//! Unified cross-platform 4-stage lifecycle orchestrator mirroring `sing-box/box.go`.
//!
//! Coordinates orthogonal managers (`HttpClientManager`, `CertificateProviderManager`,
//! `ProviderManager`, `ServiceManager`, optional `EndpointManager`, and platform
//! components such as Linux eBPF/daens or Windows Wintun) across:
//! `Initialize -> Start -> PostStart -> Started`, rolling back via `close()` on
//! any stage failure.

use std::sync::Arc;

use honk_adapter::{
    CertificateProviderManager, HttpClientManager, HttpClientSpec, Lifecycle, ProviderManager,
    ServiceManager, StartStage,
};
use honk_config::Config;

/// Top-level unified cross-platform runtime container mirroring `sing-box` `Box`.
pub struct BoxRuntime {
    pub http_clients: HttpClientManager,
    pub certificate_providers: CertificateProviderManager,
    pub providers: ProviderManager,
    pub services: ServiceManager,
    components: Vec<Arc<dyn Lifecycle>>,
}

impl Default for BoxRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl BoxRuntime {
    pub fn new() -> Self {
        Self {
            http_clients: HttpClientManager::new(),
            certificate_providers: CertificateProviderManager::new(),
            providers: ProviderManager::new(),
            services: ServiceManager::new(),
            components: Vec::new(),
        }
    }

    /// Populate orthogonal managers from a parsed [`Config`].
    pub fn from_config(cfg: &Config) -> anyhow::Result<Self> {
        let mut rt = Self::new();
        for entry in &cfg.http_clients {
            rt.http_clients.register(HttpClientSpec {
                tag: entry.tag.clone(),
                detour: entry.detour.clone(),
                disable_http3: entry.disable_http3,
                timeout_ms: entry.timeout_ms,
                idle_timeout_ms: entry.idle_timeout_ms,
            })?;
        }
        Ok(rt)
    }

    /// Register a platform or subsystem [`Lifecycle`] component (e.g. eBPF datapath,
    /// TUN inbound server, DNS router, or API listener).
    pub fn register_component(&mut self, component: Arc<dyn Lifecycle>) {
        self.components.push(component);
    }

    /// Run `Initialize -> Start -> PostStart -> Started` atomically across all
    /// managers and registered components, rolling back on any failure.
    pub async fn start(&self) -> anyhow::Result<()> {
        for stage in StartStage::ALL {
            if let Err(err) = self.start_stage(stage).await {
                let _ = self.close().await;
                return Err(err);
            }
        }
        Ok(())
    }

    async fn start_stage(&self, stage: StartStage) -> anyhow::Result<()> {
        self.certificate_providers.start_stage(stage).await?;
        self.providers.start_stage(stage).await?;
        for tag in self.services.tags() {
            if let Some(svc) = self.services.get(tag) {
                svc.start(stage).await?;
            }
        }
        for component in &self.components {
            component.start(stage).await?;
        }
        Ok(())
    }

    /// Shut down all components and managers in reverse registration order.
    pub async fn close(&self) -> anyhow::Result<()> {
        for component in self.components.iter().rev() {
            let _ = component.close().await;
        }
        let _ = self.services.close_all().await;
        let _ = self.providers.close_all().await;
        let _ = self.certificate_providers.close_all().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;

    struct RecordingComponent {
        name: String,
        fail_on: Option<StartStage>,
        log: Arc<Mutex<Vec<(String, &'static str)>>>,
    }

    #[async_trait::async_trait]
    impl Lifecycle for RecordingComponent {
        fn name(&self) -> &str {
            &self.name
        }

        async fn start(&self, stage: StartStage) -> anyhow::Result<()> {
            let label = match stage {
                StartStage::Initialize => "init",
                StartStage::Start => "start",
                StartStage::PostStart => "post",
                StartStage::Started => "started",
            };
            self.log.lock().push((self.name.clone(), label));
            if self.fail_on == Some(stage) {
                anyhow::bail!("injected failure in {} at {label}", self.name);
            }
            Ok(())
        }

        async fn close(&self) -> anyhow::Result<()> {
            self.log.lock().push((self.name.clone(), "close"));
            Ok(())
        }
    }

    #[tokio::test]
    async fn box_runtime_runs_four_stages_and_rolls_back_in_reverse() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut rt = BoxRuntime::new();
        rt.register_component(Arc::new(RecordingComponent {
            name: "dns".into(),
            fail_on: None,
            log: Arc::clone(&log),
        }));
        rt.register_component(Arc::new(RecordingComponent {
            name: "datapath".into(),
            fail_on: None,
            log: Arc::clone(&log),
        }));

        rt.start().await.unwrap();
        rt.close().await.unwrap();

        assert_eq!(
            *log.lock(),
            vec![
                ("dns".into(), "init"),
                ("datapath".into(), "init"),
                ("dns".into(), "start"),
                ("datapath".into(), "start"),
                ("dns".into(), "post"),
                ("datapath".into(), "post"),
                ("dns".into(), "started"),
                ("datapath".into(), "started"),
                ("datapath".into(), "close"),
                ("dns".into(), "close"),
            ]
        );
    }

    #[tokio::test]
    async fn box_runtime_rolls_back_on_stage_failure() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut rt = BoxRuntime::new();
        rt.register_component(Arc::new(RecordingComponent {
            name: "a".into(),
            fail_on: None,
            log: Arc::clone(&log),
        }));
        rt.register_component(Arc::new(RecordingComponent {
            name: "b".into(),
            fail_on: Some(StartStage::PostStart),
            log: Arc::clone(&log),
        }));

        assert!(rt.start().await.is_err());
        let events = log.lock().clone();
        assert!(events.contains(&("a".into(), "close")));
        assert!(events.contains(&("b".into(), "close")));
    }

    #[test]
    fn box_runtime_populates_http_clients_from_config() {
        let json = r#"{
            "http_clients": [
                { "tag": "direct-http", "disable_http3": true },
                { "tag": "proxy-http", "detour": "direct" }
            ],
            "outbounds": [{ "tag": "direct", "type": "direct" }],
            "route": { "final": "direct" }
        }"#;
        let cfg = Config::from_json_str(json).expect("parse config");
        let rt = BoxRuntime::from_config(&cfg).expect("build BoxRuntime");
        assert_eq!(rt.http_clients.len(), 2);
        assert_eq!(rt.http_clients.default_client().unwrap().tag, "direct-http");
        assert!(rt.http_clients.get("direct-http").unwrap().disable_http3);
        assert_eq!(
            rt.http_clients.get("proxy-http").unwrap().detour.as_deref(),
            Some("direct")
        );
    }
}
