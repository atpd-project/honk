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
        for cp in &cfg.certificate_providers {
            rt.certificate_providers
                .register(crate::service::cert_provider::build_provider(cp.clone()))?;
        }
        for svc in &cfg.services {
            match svc {
                honk_config::experimental::SystemServiceConfig::Mcp(_) => {}
                honk_config::experimental::SystemServiceConfig::OomKiller {
                    tag,
                    memory_limit,
                    check_interval_secs,
                    kill_on_exceed,
                } => {
                    rt.services.register(Arc::new(
                        crate::service::oomkiller::OomKillerService::new(
                            tag.clone(),
                            *memory_limit,
                            *check_interval_secs,
                            *kill_on_exceed,
                        ),
                    ))?;
                }
                #[cfg(feature = "userspace")]
                honk_config::experimental::SystemServiceConfig::SsmApi {
                    tag,
                    listen,
                    secret,
                    servers,
                } => {
                    rt.services
                        .register(Arc::new(crate::service::ssmapi::SsmApiService::new(
                            tag.clone(),
                            listen.clone(),
                            secret.clone(),
                            servers.clone(),
                        )))?;
                }
                #[cfg(not(feature = "userspace"))]
                honk_config::experimental::SystemServiceConfig::SsmApi { .. } => {}
                honk_config::experimental::SystemServiceConfig::Derp {
                    tag,
                    listen,
                    stun_port,
                    verify_client_url,
                    ..
                } => {
                    rt.services.register(Arc::new(
                        crate::service::derp::DerpService::new(
                            tag.clone(),
                            listen.clone(),
                            *stun_port,
                        )
                        .with_verify_client_url(verify_client_url.clone()),
                    ))?;
                }
                honk_config::experimental::SystemServiceConfig::Resolved { tag, listen } => {
                    rt.services.register(Arc::new(
                        crate::service::resolved::ResolvedService::new(tag.clone(), listen.clone()),
                    ))?;
                }
            }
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

/// [`Lifecycle`] adapter hosting `honk_inbound::InboundServer` inside [`BoxRuntime`].
#[cfg(feature = "userspace")]
pub struct InboundComponent {
    inbounds: Vec<honk_config::inbound::InboundConfig>,
    router: Arc<dyn honk_inbound::InboundRouter>,
    server: parking_lot::Mutex<Option<honk_inbound::InboundServer>>,
}

#[cfg(feature = "userspace")]
impl InboundComponent {
    pub fn new(
        inbounds: Vec<honk_config::inbound::InboundConfig>,
        router: Arc<dyn honk_inbound::InboundRouter>,
    ) -> Self {
        Self {
            inbounds,
            router,
            server: parking_lot::Mutex::new(None),
        }
    }
}

#[cfg(feature = "userspace")]
#[async_trait::async_trait]
impl Lifecycle for InboundComponent {
    fn name(&self) -> &str {
        "inbounds"
    }

    async fn start(&self, stage: StartStage) -> anyhow::Result<()> {
        match stage {
            StartStage::Initialize => {
                for cfg in &self.inbounds {
                    cfg.validate().map_err(anyhow::Error::msg)?;
                }
                Ok(())
            }
            StartStage::Start => {
                let userspace: Vec<_> = self
                    .inbounds
                    .iter()
                    .filter(|c| c.kind != honk_config::inbound::InboundType::Ebpf)
                    .cloned()
                    .collect();
                if !userspace.is_empty() {
                    let srv =
                        honk_inbound::InboundServer::start(&userspace, Arc::clone(&self.router))
                            .await?;
                    *self.server.lock() = Some(srv);
                }
                Ok(())
            }
            StartStage::PostStart | StartStage::Started => Ok(()),
        }
    }

    async fn close(&self) -> anyhow::Result<()> {
        if let Some(srv) = self.server.lock().take() {
            srv.shutdown();
        }
        Ok(())
    }
}

/// [`Lifecycle`] adapter hosting `honk_endpoint::EndpointManager` inside [`BoxRuntime`].
#[cfg(feature = "userspace")]
pub struct EndpointComponent {
    manager: Arc<honk_endpoint::EndpointManager>,
    router: Arc<dyn honk_inbound::InboundRouter>,
}

#[cfg(feature = "userspace")]
impl EndpointComponent {
    pub fn new(
        manager: Arc<honk_endpoint::EndpointManager>,
        router: Arc<dyn honk_inbound::InboundRouter>,
    ) -> Self {
        Self { manager, router }
    }

    pub fn manager(&self) -> &Arc<honk_endpoint::EndpointManager> {
        &self.manager
    }
}

#[cfg(feature = "userspace")]
#[async_trait::async_trait]
impl Lifecycle for EndpointComponent {
    fn name(&self) -> &str {
        "endpoints"
    }

    async fn start(&self, stage: StartStage) -> anyhow::Result<()> {
        for tag in self.manager.tags() {
            if let Some(ep) = self.manager.get(tag) {
                ep.start(stage, Arc::clone(&self.router)).await?;
            }
        }
        Ok(())
    }

    async fn close(&self) -> anyhow::Result<()> {
        self.manager.close_all().await
    }
}

/// [`honk_adapter::Provider`] adapter registering configured outbound
/// subscriptions inside [`BoxRuntime::providers`].
pub struct SubscriptionProviderAdapter {
    tag: String,
    url: String,
}

impl SubscriptionProviderAdapter {
    pub fn new(tag: String, url: String) -> Self {
        Self { tag, url }
    }

    pub fn url(&self) -> &str {
        &self.url
    }
}

#[async_trait::async_trait]
impl honk_adapter::Provider for SubscriptionProviderAdapter {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "remote"
    }

    async fn start(&self, _stage: StartStage) -> anyhow::Result<()> {
        Ok(())
    }

    async fn update(&self) -> anyhow::Result<()> {
        Ok(())
    }

    async fn close(&self) -> anyhow::Result<()> {
        Ok(())
    }
}

/// Cross-platform background URLTest/Score health-check lifecycle component.
#[cfg(feature = "userspace")]
pub struct HealthCheckComponent {
    alive: Arc<honk_outbound::alive::AliveDialerSet>,
    interval: std::time::Duration,
    timeout: std::time::Duration,
    task: parking_lot::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

#[cfg(feature = "userspace")]
impl HealthCheckComponent {
    pub fn new(
        alive: Arc<honk_outbound::alive::AliveDialerSet>,
        interval: std::time::Duration,
        timeout: std::time::Duration,
    ) -> Self {
        Self {
            alive,
            interval,
            timeout,
            task: parking_lot::Mutex::new(None),
        }
    }
}

#[cfg(feature = "userspace")]
#[async_trait::async_trait]
impl Lifecycle for HealthCheckComponent {
    fn name(&self) -> &str {
        "health_check"
    }

    async fn start(&self, stage: StartStage) -> anyhow::Result<()> {
        if stage == StartStage::Started {
            let handle = self
                .alive
                .spawn_health_check_loop(self.interval, self.timeout);
            *self.task.lock() = Some(handle);
        }
        Ok(())
    }

    async fn close(&self) -> anyhow::Result<()> {
        if let Some(handle) = self.task.lock().take() {
            handle.abort();
        }
        Ok(())
    }
}

/// Cross-platform Tailscale/Headscale runtime lifecycle component for [`BoxRuntime`].
#[cfg(all(feature = "userspace", feature = "tailscale"))]
pub struct TailscaleComponent {
    config: Config,
    state_db: Option<Arc<crate::state::StateDb>>,
    manager: tokio::sync::Mutex<Option<Arc<crate::tailscale::TailscaleManager>>>,
}

#[cfg(all(feature = "userspace", feature = "tailscale"))]
impl TailscaleComponent {
    pub fn new(config: Config, state_db: Option<Arc<crate::state::StateDb>>) -> Self {
        Self {
            config,
            state_db,
            manager: tokio::sync::Mutex::new(None),
        }
    }
}

#[cfg(all(feature = "userspace", feature = "tailscale"))]
#[async_trait::async_trait]
impl Lifecycle for TailscaleComponent {
    fn name(&self) -> &str {
        "tailscale"
    }

    async fn start(&self, stage: StartStage) -> anyhow::Result<()> {
        if stage == StartStage::Start && self.config.has_tailscales() {
            let mgr = crate::tailscale::TailscaleManager::start_all(
                &self.config,
                self.state_db.clone(),
                Arc::new(|name| {
                    tracing::debug!(instance = %name, "tailscale liveness changed");
                }),
            )
            .await?;
            *self.manager.lock().await = Some(mgr);
        }
        Ok(())
    }

    async fn close(&self) -> anyhow::Result<()> {
        if let Some(mgr) = self.manager.lock().await.take() {
            mgr.shutdown().await;
        }
        Ok(())
    }
}

/// Cross-platform subscription fetch & periodic refresh lifecycle component.
#[cfg(feature = "userspace")]
pub struct SubscriptionRefreshComponent {
    base_config: Config,
    userspace: Arc<crate::userspace::UserspaceRouter>,
    task: parking_lot::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

#[cfg(feature = "userspace")]
impl SubscriptionRefreshComponent {
    pub fn new(base_config: Config, userspace: Arc<crate::userspace::UserspaceRouter>) -> Self {
        Self {
            base_config,
            userspace,
            task: parking_lot::Mutex::new(None),
        }
    }

    async fn refresh_once(
        base_config: &Config,
        userspace: &crate::userspace::UserspaceRouter,
    ) -> anyhow::Result<usize> {
        let mgr = crate::subscription::SubscriptionManager::new()?;
        let mut merged = base_config.clone();
        let mut existing_names: std::collections::HashSet<String> =
            merged.nodes.iter().map(|n| n.name.clone()).collect();
        let mut added = 0usize;
        for sub in base_config.subscriptions.iter().filter(|s| s.enabled) {
            match mgr.fetch(sub).await {
                Ok(nodes) => {
                    for node in nodes {
                        if existing_names.insert(node.name.clone()) {
                            merged.nodes.push(node);
                            added += 1;
                        }
                    }
                }
                Err(err) => {
                    tracing::warn!(subscription = %sub.name, error = %err, "subscription fetch failed");
                }
            }
        }
        if added > 0 {
            userspace.reload(&merged)?;
        }
        Ok(added)
    }
}

#[cfg(feature = "userspace")]
#[async_trait::async_trait]
impl Lifecycle for SubscriptionRefreshComponent {
    fn name(&self) -> &str {
        "subscriptions"
    }

    async fn start(&self, stage: StartStage) -> anyhow::Result<()> {
        if stage == StartStage::Initialize {
            match Self::refresh_once(&self.base_config, &self.userspace).await {
                Ok(added) if added > 0 => {
                    tracing::info!(added, "initial cross-platform subscription nodes loaded");
                }
                Ok(_) => {}
                Err(err) => {
                    tracing::warn!(error = %err, "initial subscription refresh failed");
                }
            }
        } else if stage == StartStage::Started {
            let min_interval = self
                .base_config
                .subscriptions
                .iter()
                .filter(|s| s.enabled && s.update_interval > 0)
                .map(|s| s.update_interval)
                .min();
            if let Some(secs) = min_interval {
                let period = std::time::Duration::from_secs(secs.max(60));
                let base_config = self.base_config.clone();
                let userspace = Arc::clone(&self.userspace);
                let handle = tokio::spawn(async move {
                    let mut ticker = tokio::time::interval(period);
                    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    ticker.tick().await;
                    loop {
                        ticker.tick().await;
                        if let Err(err) = Self::refresh_once(&base_config, &userspace).await {
                            tracing::warn!(error = %err, "periodic subscription refresh failed");
                        }
                    }
                });
                *self.task.lock() = Some(handle);
            }
        }
        Ok(())
    }

    async fn close(&self) -> anyhow::Result<()> {
        if let Some(handle) = self.task.lock().take() {
            handle.abort();
        }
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
