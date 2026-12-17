#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_support {
    #[cfg(test)]
    #[global_allocator]
    pub(crate) static GLOBAL: &stats_alloc::StatsAlloc<std::alloc::System> =
        &stats_alloc::INSTRUMENTED_SYSTEM;

    #[cfg(all(test, feature = "ebpf"))]
    pub(crate) use honk_ebpf_runtime::test_support::optmem;
    #[cfg(test)]
    pub(crate) mod routed_udp;

    pub fn run_exact_in_child(env: &str, name: &str) -> bool {
        if std::env::var(env).as_deref() == Ok(name) {
            return false;
        }
        let executable = std::env::current_exe().unwrap();
        let listed = std::process::Command::new(&executable)
            .args(["--exact", name, "--list", "--format", "terse"])
            .output()
            .unwrap();
        assert!(listed.status.success());
        assert_eq!(
            String::from_utf8(listed.stdout).unwrap().trim(),
            format!("{name}: test")
        );
        assert!(
            std::process::Command::new(executable)
                .args(["--exact", name, "--test-threads=1", "--nocapture"])
                .env(env, name)
                .status()
                .unwrap()
                .success()
        );
        true
    }

    /// A no-auth SOCKS5 server that relays IPv4 CONNECT requests over real
    /// sockets and records each requested target.
    pub struct Socks5Relay {
        pub addr: std::net::SocketAddr,
        pub requests: std::sync::Arc<parking_lot::Mutex<Vec<std::net::SocketAddr>>>,
    }

    pub async fn socks5_relay() -> Socks5Relay {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests: std::sync::Arc<parking_lot::Mutex<Vec<_>>> = std::sync::Arc::default();
        let log = std::sync::Arc::clone(&requests);
        tokio::spawn(async move {
            loop {
                let (mut client, _) = listener.accept().await.unwrap();
                let log = std::sync::Arc::clone(&log);
                tokio::spawn(async move {
                    let mut greeting = [0u8; 2];
                    client.read_exact(&mut greeting).await.unwrap();
                    let mut methods = vec![0u8; greeting[1] as usize];
                    client.read_exact(&mut methods).await.unwrap();
                    client.write_all(&[5, 0]).await.unwrap();
                    let mut request = [0u8; 10];
                    client.read_exact(&mut request).await.unwrap();
                    assert_eq!(request[..4], [5, 1, 0, 1], "IPv4 CONNECT");
                    let target = std::net::SocketAddr::from((
                        [request[4], request[5], request[6], request[7]],
                        u16::from_be_bytes([request[8], request[9]]),
                    ));
                    log.lock().push(target);
                    let mut upstream = tokio::net::TcpStream::connect(target).await.unwrap();
                    client
                        .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                        .await
                        .unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                });
            }
        });
        Socks5Relay { addr, requests }
    }

    /// A chain `via` from a SOCKS5 `front` to a SOCKS5 `land`, then its hops.
    pub fn socks5_chain(
        front: &Socks5Relay,
        land: &Socks5Relay,
    ) -> [honk_config::node::Node; 3] {
        use honk_config::node::{Node, OutboundConfig};

        let socks5 = |name: &str, relay: &Socks5Relay| {
            let mut node = Node {
                name: name.into(),
                address: relay.addr.to_string(),
                port: relay.addr.port(),
                outbound: OutboundConfig::Socks5(Default::default()),
                ..Default::default()
            };
            node.id = node.derive_id();
            node
        };
        let front = socks5("front", front);
        let land = socks5("land", land);
        let via = Node::chain_from_nodes("via", &[&front, &land]).unwrap();
        [via, front, land]
    }

    /// Minimal RFC 9849 (`0xfe0d`) ECHConfigList accepted by both `honk-config` and BoringSSL.
    pub const VALID_ECH_CONFIG_B64: &str =
        "AD7+DQA6AQAgACBCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQgAEAAEAAUALZXhhbXBsZS5jb20AAA==";
}

pub use honk_outbound::alive as outbound;
pub use honk_outbound::group;
pub use honk_outbound::proxy;

/// Build-time release tag or Git description; package version without Git metadata.
pub const VERSION: &str = env!("HONK_VERSION");
/// The commit this binary was built from; empty when the build had no Git checkout.
pub const REVISION: &str = env!("HONK_REVISION");
/// The target triple this binary was built for.
pub const TARGET: &str = env!("HONK_TARGET");

pub use platform::configure_process_environment;

use honk_config::Config;
use honk_config::diagnostic::{DetailedDiagnostic, report_detailed_diagnostics};
use honk_config::error::DetailedConfigError;
pub use configuration::load_operator_config;
#[cfg(feature = "native-api")]
pub use configuration::{admit_operator_config, load_operator_config_captured};
pub use logging::console_log_layer;
use logging::{
    LOG_FILE_LIMIT, LocalTime, QUIET_LOG_TARGETS, RotatingLogFile, console_ansi,
    resolved_log_file_path,
};
#[cfg(test)]
use state::startup::open_state_db;
use state::startup::{DeferredClaimSpec, claim_state, claim_state_with_spec, spawn_open_state_db};
use std::path::PathBuf;
use std::sync::Arc;
use tracing::{error, info, warn};


mod unix_cli;
mod unix_process;
pub use unix_cli::{
    AdminCommand, ClashCommand, Cli, ConfigCommand, ConfigStore, handle_clash_command,
    handle_clash_command_with_native, preload_startup_btf,
};
pub(crate) use unix_process::*;

/// Default eBPF object file embedded into the binary.
/// Built-in eBPF object embedded at compile time by build.rs.
/// `--bpf-object` CLI flag overrides this at runtime.
#[cfg(feature = "ebpf")]
pub use honk_ebpf_runtime::DEFAULT_BPF_OBJECT;


/// Returns whether NFQUEUE was requested but disabled because it is unavailable.
fn prepare_nfqueue_startup(config: &mut Config, mock_mode: bool) -> bool {
    if !config.global().nfqueue_enable {
        return false;
    }

    let reason = if platform::is_android_host() {
        Some("rooted Android supports device-local interception without NFQUEUE".to_string())
    } else if mock_mode {
        Some("the mock eBPF backend was selected".to_string())
    } else {
        #[cfg(not(feature = "ebpf"))]
        {
            Some("honk-core was built without the ebpf feature".to_string())
        }
        #[cfg(feature = "ebpf")]
        {
            honk_nfqueue::preflight()
                .err()
                .map(|error| error.to_string())
        }
    };

    if let Some(reason) = reason {
        warn!(
            requested = true,
            %reason,
            "NFQUEUE is unavailable at startup; continuing with NFQUEUE staging disabled"
        );
        config.global_mut().nfqueue_enable = false;
        return true;
    }
    false
}

fn probe_runtime_data_dir(path: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;

    std::fs::create_dir_all(path)?;
    if !std::fs::metadata(path)?.is_dir() {
        return Err(std::io::Error::other(
            "runtime data path is not a directory",
        ));
    }

    let probe = path.join(format!(
        ".honk-write-probe-{}",
        uuid::Uuid::new_v4().as_simple()
    ));
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&probe)?;
    drop(file);
    std::fs::remove_file(probe)
}

fn prepare_runtime_data_dir_with_fallback(
    requested: &std::path::Path,
    fallback: impl FnOnce() -> std::io::Result<PathBuf>,
) -> anyhow::Result<(PathBuf, Option<std::io::Error>)> {
    let requested_error = match probe_runtime_data_dir(requested) {
        Ok(()) => return Ok((requested.to_path_buf(), None)),
        Err(error) => error,
    };
    let fallback = fallback().map_err(|fallback_error| {
        anyhow::anyhow!(
            "runtime data directory {} is unusable: {requested_error}; determine fallback working directory: {fallback_error}",
            requested.display()
        )
    })?;
    probe_runtime_data_dir(&fallback).map_err(|fallback_error| {
        anyhow::anyhow!(
            "runtime data directory {} is unusable: {requested_error}; fallback {} is unusable: {fallback_error}",
            requested.display(),
            fallback.display()
        )
    })?;
    Ok((fallback, Some(requested_error)))
}

fn prepare_runtime_data_dir(
    requested: &std::path::Path,
) -> anyhow::Result<(PathBuf, Option<std::io::Error>)> {
    prepare_runtime_data_dir_with_fallback(requested, std::env::current_dir)
}

/// A cached Clash mode still in `modes`, else `default_mode`, else `Rule`.
#[cfg(feature = "clash-api")]
fn startup_clash_mode(
    mode_db: Option<&state::cache::CacheDb>,
    modes: &[String],
    default_mode: &str,
) -> String {
    let known = |mode: &str| honk_config::experimental::clash_mode_id(modes, mode).is_some();
    mode_db
        .and_then(|db| db.load_clash_mode())
        .filter(|mode| known(mode))
        .or_else(|| known(default_mode).then(|| default_mode.to_owned()))
        .unwrap_or_else(|| "Rule".to_owned())
}

fn report_startup_failure(diagnostics: &[DetailedDiagnostic]) {
    for diagnostic in diagnostics.iter().filter(|diagnostic| !diagnostic.terminal) {
        eprintln!(
            "{:?} code={} setting={} value={}: {}",
            diagnostic.severity,
            diagnostic.code,
            diagnostic.setting,
            diagnostic.value,
            diagnostic.message,
        );
    }
}

/// Render one runtime admission rejection at the process reporting boundary.
pub(crate) fn report_runtime_admission_error(error: &DetailedConfigError) {
    let diagnostic = error.diagnostic.as_ref();
    tracing::warn!(
        code = diagnostic.code,
        setting = %diagnostic.setting,
        value = %diagnostic.value,
        "runtime configuration rejected: {}",
        diagnostic.message
    );
}

/// Startup failed after the backend, watcher and maintenance owners went live;
/// the singleton lock must outlive their joined cleanup.
async fn abort_startup(
    control_plane: &mut control::ControlPlane,
    subscriptions: subscription::SubscriptionSupervisor,
    error: anyhow::Error,
) -> anyhow::Error {
    let error = control_plane.abort_startup(error).await;
    if let Err(shutdown) = subscriptions.shutdown().await {
        warn!(%shutdown, "subscription startup state failed to stop");
    }
    error
}

async fn prepare_startup_subscriptions(
    config: &mut honk_config::Config,
    store: Option<subscription::SubscriptionStore>,
    diagnostics: Vec<honk_config::diagnostic::DetailedDiagnostic>,
) -> anyhow::Result<(
    subscription::SubscriptionSupervisor,
    config_diagnostics::DiagnosticBuckets,
)> {
    let mut supervisor =
        subscription::SubscriptionSupervisor::prepare(config, store, diagnostics).await?;
    let diagnostics = supervisor.take_startup_diagnostics();
    *config = config
        .clone()
        .assemble(honk_config::resolve_group_filters)
        .map_err(|error| anyhow::anyhow!("invalid assembled configuration: {error}"))?;
    for group in &config.groups {
        info!(
            "Group '{}' resolved {} node(s)",
            group.name,
            group.nodes.len()
        );
    }
    info!(
        "Loaded {} nodes, {} groups, {} routing rules",
        config.nodes.len(),
        config.groups.len(),
        config.routing.rules.len()
    );
    Ok((supervisor, diagnostics))
}

async fn prepare_control_plane_inputs(
    mut config: honk_config::Config,
    dns_socket_budget: dns::transport::DnsSocketBudget,
    resource_budget: control::ResourceBudget,
) -> anyhow::Result<control::PreparedControlPlane> {
    let queued = std::time::Instant::now();
    dns::ecs::resolve_client_subnet(&mut config.dns).await;
    rule_set_remote::prepare_remote_rule_sets(&mut config).await?;
    tokio::task::spawn_blocking(move || {
        let started = std::time::Instant::now();
        let dns_client_subnet = config
            .dns
            .effective_client_subnet()
            .map_err(anyhow::Error::new)?;
        let traffic_geo = routing::GeoRequirements::for_traffic(&config.routing.rules);
        let dns_geo = dns::routing::DnsRouter::geo_requirements(&config.dns);
        let geo_sources = routing::GeoSourceSet::load(&traffic_geo.union(&dns_geo));
        let mut shared = routing::SharedMatchers::default();
        let router = routing::Router::from_config_sharing(
            &config.routing,
            &config.experimental.clash_api.effective_modes(),
            &geo_sources,
            &mut shared,
        )?;
        info!(
            queue_ms = format_args!("{:.1}", (started - queued).as_secs_f64() * 1000.0),
            compile_ms = format_args!("{:.1}", started.elapsed().as_secs_f64() * 1000.0),
            "Router ready with {} compiled routes",
            router.route_count()
        );

        let proxy_registry = std::sync::Arc::new(proxy::ProxyRegistry::default_resolver()?);
        info!(
            "Proxy registry ready ({} handlers)",
            proxy_registry.handler_count()
        );

        let dns_cache = std::sync::Arc::new(tokio::sync::Mutex::new(dns::cache::DnsCache::new(
            config.dns.cache.max_size,
        )));
        let dns_router = std::sync::Arc::new(dns::routing::DnsRouter::new_sharing(
            &config.dns,
            &config.experimental.clash_api.effective_modes(),
            &geo_sources,
            &mut shared,
        )?);
        drop((geo_sources, shared));
        platform::reclaim_heap_pages();
        let dns_upstream_pool = std::sync::Arc::new(
            dns::upstream_pool::UpstreamPool::new_with_proxy_and_bootstrap(
                &config.dns.upstream,
                dns_router.clone(),
                Some(proxy_registry.clone()),
                config.nodes.clone(),
                config.groups.clone(),
                honk_outbound::bootstrap::BootstrapResolver::parse(
                    &config.global().bootstrap_resolver,
                ),
                config.dns.strategy,
            )?
            .with_socket_budget(dns_socket_budget.clone())
            .with_client_subnet(dns_client_subnet)
            .with_timeouts(
                std::time::Duration::from_millis(config.global().dns_resolve_timeout_ms),
                std::time::Duration::from_millis(config.global().connect_timeout_ms),
            ),
        );
        for u in &config.dns.upstream {
            info!(
                "DNS upstream config: name={} addr={} proto={:?} outbound={:?}",
                u.name, u.address, u.protocol, u.outbound
            );
        }
        let hosts_sources = dns::forwarder::HostsSourceSet::load(&config.dns)?;
        let dns_policy = dns::policy::PolicyId::from_config_with_artifacts(
            &config.dns,
            &hosts_sources.fingerprint(),
            &dns_router.geo_fingerprint(),
        )?;
        let hosts_snapshot = hosts_sources.parse()?;
        let dns_forwarder = std::sync::Arc::new(
            dns::forwarder::DnsForwarder::new(
                dns_upstream_pool.clone() as std::sync::Arc<dyn dns::forwarder::DnsUpstreamPool>,
                dns_cache,
                dns_router,
            )
            .with_socket_budget(dns_socket_budget)
            .with_configured_upstreams(&config.dns)
            .with_timeouts(
                std::time::Duration::from_millis(config.global().dns_resolve_timeout_ms),
                std::time::Duration::from_millis(config.global().connect_timeout_ms),
            )
            .with_strategy(config.dns.strategy)
            .with_cache_enabled(config.dns.cache.enabled)
            .with_cache_ttl(config.dns.cache.ttl.min(u64::from(u32::MAX)) as u32)
            .with_stale_reply_ttl(config.dns.cache.stale_reply_ttl)
            .with_fakeip_config(config.dns.fakeip.as_ref(), None)
            .with_policy_id(dns_policy)
            .with_hosts_snapshot(hosts_snapshot)
            .with_node_hosts(dns::node_host::index(&config)),
        );
        info!("DNS forwarder ready");

        control::PreparedControlPlane::prepare(
            config,
            router,
            proxy_registry,
            dns_forwarder,
            dns_upstream_pool,
            resource_budget,
        )
    })
    .await
    .map_err(|error| anyhow::anyhow!("control-plane preparation blocking task panicked: {error}"))?
}

/// Runtime handles passed from `honk-core` into the external `honk-clash-api`
/// crate so `honk-core` stays free of Clash HTTP/WebSocket server dependencies.
#[cfg(feature = "clash-api")]
pub struct ClashApiLaunch {
    pub listen: std::net::SocketAddr,
    pub ready_rx: tokio::sync::oneshot::Receiver<()>,
    pub diagnostics: config_diagnostics::SharedDiagnostics,
    pub config: Arc<tokio::sync::RwLock<Arc<Config>>>,
    pub stats: Arc<stats::StatsManager>,
    pub alive_set: Arc<outbound::AliveDialerSet>,
    pub group_manager: group::SharedGroupManager,
    pub cache_db: Option<Arc<state::cache::CacheDb>>,
    pub connection_tracker: Arc<connection_tracker::ConnectionTracker>,
    pub proxy_registry: Arc<proxy::ProxyRegistry>,
    pub runtime_registry: honk_outbound::runtime::SharedRuntimeRegistry,
    pub mode_state: mode::SharedModeState,
    pub datapath_flags: mode::DatapathFlagsHandle,
    pub control: Option<control::ControlClient>,
    pub ui_download: Arc<tokio::sync::Mutex<Option<control::ui_download::UiDownloadTask>>>,
    pub secret: String,
    pub connection_pool: Arc<pool::ConnectionPool>,
    pub external_ui: String,
    pub router: Arc<tokio::sync::RwLock<routing::Router>>,
    pub log_handle: clash_log::ClashLogHandle,
    pub dns_service: dns::DnsService,
}

#[cfg(feature = "clash-api")]
pub type ClashApiFactory =
    Box<dyn FnOnce(ClashApiLaunch) -> anyhow::Result<Arc<dyn honk_adapter::Lifecycle>> + Send>;

pub async fn run(cli: Cli) -> anyhow::Result<()> {
    #[cfg(feature = "clash-api")]
    {
        run_with_clash_api(cli, None).await
    }
    #[cfg(not(feature = "clash-api"))]
    {
        run_with_clash_api(cli).await
    }
}

pub async fn run_with_clash_api(
    cli: Cli,
    #[cfg(feature = "clash-api")] clash_api_factory: Option<ClashApiFactory>,
) -> anyhow::Result<()> {
    run_with_apis(
        cli,
        #[cfg(feature = "clash-api")]
        clash_api_factory,
        #[cfg(feature = "native-api")]
        None,
    )
    .await
}

pub async fn run_with_apis(
    cli: Cli,
    #[cfg(feature = "clash-api")] clash_api_factory: Option<ClashApiFactory>,
    #[cfg(feature = "native-api")] native_api_bridge: Option<Box<dyn native_bridge::NativeApiBridge>>,
) -> anyhow::Result<()> {
    #[cfg(feature = "native-api")]
    let started_at = std::time::SystemTime::now();
    #[cfg(feature = "native-api")]
    let started = std::time::Instant::now();
    // Load the configuration before initializing logging so `log_level` in
    // the config file is honored (previously only --debug/RUST_LOG had any
    // effect and config log_level was silently ignored).
    let mut diagnostics = Vec::new();
    #[cfg(feature = "native-api")]
    let mut native_sources = None;
    #[cfg(not(feature = "native-api"))]
    anyhow::ensure!(
        cli.store == ConfigStore::File,
        "--store db needs the native-api feature"
    );
    let mock_mode = cli.mock_ebpf || cfg!(not(feature = "ebpf"));
    // Everything else in `run` drops before it.
    let _instance_lock = instance_lock(mock_mode)?;
    #[cfg(feature = "ebpf")]
    let btf_preload = (!mock_mode).then(|| {
        ebpf::real::spawn_kernel_btf_load_with_object_and_cache(
            cli.bpf_object.is_none().then_some(DEFAULT_BPF_OBJECT),
            Some(&cli.data_dir),
        )
    });
    #[cfg(feature = "native-api")]
    let mut db_startup_meta: Option<(Arc<state::StateDb>, PathBuf)> = None;
    let startup = (|| -> anyhow::Result<_> {
        #[cfg(feature = "native-api")]
        let mut config = if cli.store == ConfigStore::Db {
            // DbStore needs an absolute, lexically normal entry; a missing -c
            // is fine once the db holds a revision.
            let bridge = native_api_bridge.as_deref().ok_or_else(|| {
                anyhow::anyhow!("--store db requires a registered native-api bridge")
            })?;
            let entry =
                std::fs::canonicalize(&cli.config).or_else(|_| std::path::absolute(&cli.config))?;
            let startup = bridge.open_db(&entry, &cli.data_dir, &mut diagnostics)?;
            native_sources = Some(startup.sources);
            db_startup_meta = Some((startup.state, startup.entry));
            startup.config
        } else {
            let (config, sources) = load_operator_config_captured(&cli.config, &mut diagnostics)?;
            anyhow::ensure!(
                sources.is_some() || !config.experimental.native_api.config_write,
                "native configuration administration requires a dae source file"
            );
            native_sources = sources;
            config
        };
        #[cfg(not(feature = "native-api"))]
        let mut config = load_operator_config(cli.config.to_str().unwrap(), &mut diagnostics)?;
        #[cfg(not(feature = "native-api"))]
        anyhow::ensure!(
            !config.experimental.native_api.enabled,
            "native-api feature is required"
        );
        #[cfg(not(feature = "dns-syslog"))]
        audit::validate_config(&config.log)?;
        platform::validate_android_datapath_config(
            &config,
            cfg!(target_os = "android") && !mock_mode,
        )?;
        let requested_data_dir = PathBuf::from(&config.global().data_dir);
        let (runtime_data_dir, data_dir_creation_error) =
            prepare_runtime_data_dir(&requested_data_dir)?;
        #[cfg(feature = "native-api")]
        anyhow::ensure!(
            cli.store == ConfigStore::File || runtime_data_dir == requested_data_dir,
            "the configuration db needs its data directory {}; refusing to fall back to {}",
            requested_data_dir.display(),
            runtime_data_dir.display()
        );
        #[cfg(feature = "native-api")]
        anyhow::ensure!(
            !(config.experimental.native_api.enabled
                && config.experimental.native_api.password_auth
                && runtime_data_dir != requested_data_dir),
            "native API password login needs its configured data directory {}; refusing to fall back to {}",
            requested_data_dir.display(),
            runtime_data_dir.display()
        );
        honk_config::paths::set_data_dir(runtime_data_dir).map_err(|requested| {
            anyhow::anyhow!(
                "runtime data directory is already {}; cannot switch to {}",
                honk_config::paths::data_dir().display(),
                requested.display()
            )
        })?;
        // Make `direct`/`block` usable as group members without declaring them
        // in the config (Direct/Block protocols → DirectHandler/BlockHandler).
        config.ensure_builtin_nodes();

        // Effective log level: --debug flag > RUST_LOG env > config log.level >
        // "info".
        let config_level = config.log.effective_level();
        let default_level = if cli.debug { "debug" } else { config_level };
        let env_filter =
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                tracing_subscriber::EnvFilter::new(format!("{default_level},{QUIET_LOG_TARGETS}"))
            });

        let log_file_path = resolved_log_file_path(&config, cli.log_file.as_deref());
        let (log_file_layer, log_file_level) = if let Some(path) = log_file_path.as_ref() {
            let file = RotatingLogFile::open(path, LOG_FILE_LIMIT)?;
            let (filter, level) = tracing_subscriber::reload::Layer::new(env_filter.clone());
            (
                Some(
                    tracing_subscriber::fmt::layer()
                        .with_timer(LocalTime)
                        .with_ansi(false)
                        .with_writer(std::sync::Mutex::new(file))
                        .with_filter(filter),
                ),
                Some(level),
            )
        } else {
            (None, None)
        };
        Ok((
            config,
            requested_data_dir,
            data_dir_creation_error,
            log_file_path,
            log_file_layer,
            log_file_level,
            env_filter,
        ))
    })();
    let (
        mut config,
        requested_data_dir,
        data_dir_creation_error,
        log_file_path,
        log_file_layer,
        log_file_level,
        env_filter,
    ) = match startup {
        Ok(startup) => startup,
        Err(error) => {
            report_startup_failure(&diagnostics);
            return Err(error);
        }
    };

    // Console, optional file, and Clash API output use independent layers.
    // With no `/logs` subscription, the API layer contributes no callsite interest.
    #[cfg(feature = "clash-api")]
    let (clash_log_layer, clash_log_handle) = clash_log::layer();
    #[cfg(feature = "native-api")]
    let native_log_layer = native_api_bridge
        .as_deref()
        .map(|bridge| bridge.tracing_layer());

    use tracing_subscriber::prelude::*;
    let (console_filter, console_level) =
        tracing_subscriber::reload::Layer::new(env_filter.clone());
    let registry = tracing_subscriber::registry();
    #[cfg(feature = "native-api")]
    let registry = registry.with(native_log_layer);
    let registry = registry
        .with(console_log_layer(
            cli.disable_timestamp,
            console_ansi(
                std::io::IsTerminal::is_terminal(&std::io::stdout()),
                std::env::var_os("NO_COLOR").as_deref(),
            ),
            std::io::stdout,
            console_filter,
        ))
        .with(log_file_layer);
    #[cfg(feature = "clash-api")]
    let registry = registry.with(clash_log_layer);
    registry.init();
    #[cfg(feature = "native-api")]
    let engine_level = {
        let mut engine = native_bridge::EngineLevel::default();
        engine.push(console_level, env_filter.clone());
        if let Some(level) = log_file_level {
            engine.push(level, env_filter);
        }
        engine
    };
    #[cfg(not(feature = "native-api"))]
    let _ = (console_level, log_file_level, env_filter);

    info!(
        since_main_ms = format_args!(
            "{:.1}",
            platform::PROCESS_ENTRY
                .get()
                .map_or(0.0, |entry| entry.elapsed().as_secs_f64() * 1000.0)
        ),
        "honk-core {} starting", VERSION
    );
    info!("Config: {}", cli.config.display());
    if let Some(error) = data_dir_creation_error {
        warn!(
            requested = %requested_data_dir.display(),
            fallback = %honk_config::paths::data_dir().display(),
            %error,
            "Runtime data directory is unusable; using process working directory"
        );
    }
    report_detailed_diagnostics(&diagnostics);
    info!(directory = %honk_config::paths::data_dir().display(), "Runtime data directory configured");
    let degradations = Arc::new(degradations::Degradations::default());
    #[cfg(all(feature = "ebpf", not(target_os = "android")))]
    let (mut _dae0_guard, daens_cfg_tx, mut daens_setup_task) = if !mock_mode {
        let (pending, tx, handle) = daens::spawn_startup_daens()?;
        (Some(pending), Some(tx), Some(handle))
    } else {
        (None, None, None)
    };
    #[cfg(all(feature = "ebpf", target_os = "android"))]
    let (mut _dae0_guard, mut daens_setup_task): (
        Option<daens::Dae0Guard>,
        Option<std::thread::JoinHandle<anyhow::Result<()>>>,
    ) = (None, None);
    #[cfg(feature = "native-api")]
    let db_store_state = db_startup_meta
        .as_ref()
        .map(|(state, _)| Arc::clone(state));
    #[cfg(not(feature = "native-api"))]
    let db_store_state: Option<Arc<state::StateDb>> = None;
    let state_db_task = if db_store_state.is_none() {
        spawn_open_state_db(
            cli.store == ConfigStore::Db,
            &config,
            honk_config::paths::data_dir().to_path_buf(),
            Arc::clone(&degradations),
        )
    } else {
        None
    };
    let legacy_cache = {
        let (path, cache_id) = config.experimental.cache_file.legacy_cache_file();
        let config_dir = cli.config.parent();
        #[cfg(feature = "native-api")]
        let config_dir = db_startup_meta
            .as_ref()
            .map_or(config_dir, |(_, entry)| entry.parent());
        state::import::LegacyCache::locate(path, cache_id, config_dir)
    };
    if let Some(path) = log_file_path.as_ref() {
        info!(path = %path.display(), "File logging enabled");
    }

    let effective_nofile = match raise_nofile_rlimit() {
        Ok(limit) => limit,
        Err(error) => {
            warn!(%error, "Failed to read NOFILE rlimit; using conservative budget");
            1_024
        }
    };
    let mut resource_budget = control::ResourceBudget::for_nofile(effective_nofile);
    match total_memory_bytes() {
        Some(memory) => resource_budget = resource_budget.with_memory(memory),
        None => warn!(
            "Failed to read MemTotal; using descriptor-only UDP endpoints and the default DNS query ceiling"
        ),
    }
    let dns_socket_budget = dns::transport::DnsSocketBudget::new(resource_budget.dns_sockets);
    let tcp_flow_max = resource_budget.active_tcp_flows.saturating_mul(2);
    if tcp_flow_max < 256 {
        warn!(
            nofile = resource_budget.effective_nofile,
            tcp_floor = resource_budget.active_tcp_flows,
            tcp_max = tcp_flow_max,
            "Low TCP flow admission ceiling; raise RLIMIT_NOFILE in the service limits to avoid gateway-wide backpressure"
        );
    }

    honk_outbound::util::init_bypass_mark(config.global().effective_so_mark())?;
    #[cfg(all(target_os = "android", feature = "ebpf"))]
    honk_outbound::util::set_wan_device(detect_default_interface().as_deref());

    #[cfg(feature = "ebpf")]
    let bpf_object_bytes: Option<std::borrow::Cow<'static, [u8]>> = if cli.mock_ebpf {
        None
    } else {
        Some(match &cli.bpf_object {
            Some(path) => {
                info!("Loading real eBPF backend from {}", path.display());
                std::borrow::Cow::Owned(std::fs::read(path).map_err(|e| {
                    anyhow::anyhow!("failed to read eBPF object file {}: {}", path.display(), e)
                })?)
            }
            None => {
                info!("Loading real eBPF backend from built-in object");
                std::borrow::Cow::Borrowed(DEFAULT_BPF_OBJECT)
            }
        })
    };

    #[cfg(feature = "ebpf")]
    if bpf_object_bytes.is_some() {
        raise_memlock_rlimit();
    }

    #[cfg(all(feature = "ebpf", target_os = "android"))]
    if let Some(object) = bpf_object_bytes.as_deref() {
        ebpf::real::android_preflight(object, config.global().effective_so_mark())
            .map_err(|error| error.context("Android eBPF phase-0 preflight"))?;
        info!("Android eBPF phase-0 preflight passed without network mutations");
    }

    // Install the bootstrap resolver for proxy-server hostname lookups so
    // node dials never depend on the (potentially self-intercepted) regular
    // DNS path — without it a restart can deadlock: nodes are unreachable
    // because their hostnames do not resolve, and the hostnames do not
    // resolve because no node is reachable yet.
    honk_outbound::bootstrap::set_global(honk_outbound::bootstrap::BootstrapResolver::parse(
        &config.global().bootstrap_resolver,
    ));
    if !config.global().bootstrap_resolver.is_empty() {
        info!("Bootstrap resolver: {}", config.global().bootstrap_resolver);
    }

    #[cfg(feature = "native-api")]
    if let Some(bridge) = native_api_bridge.as_deref() {
        bridge.record_db()?;
    }
    let deferred_subscriptions = cfg!(target_os = "android") && !mock_mode;
    let strict_state_db =
        cli.store == ConfigStore::Db || config.experimental.native_api.password_auth;
    let defer_state_claim = db_store_state.is_none()
        && state_db_task.is_some()
        && !strict_state_db
        && (deferred_subscriptions || config.subscriptions.is_empty());
    let (state_db, claimed_subscriptions, deferred_state_claim) = if defer_state_claim {
        (
            None,
            None,
            Some((
                state_db_task.expect("checked above"),
                DeferredClaimSpec::from_config(&config),
            )),
        )
    } else {
        let (opened_db, state_reset) = match state_db_task {
            Some(task) => task
                .join()
                .map_err(|_| anyhow::anyhow!("state database loader thread panicked"))??,
            None => (None, false),
        };
        let claimed = claim_state(
            db_store_state.or(opened_db),
            state_reset,
            &config,
            honk_config::paths::data_dir(),
            subscription::legacy_store_roots(),
            &degradations,
        );
        (claimed.state_db, claimed.subscriptions, None)
    };
    let mut subscription_inputs = Some((claimed_subscriptions, diagnostics));
    let mut prepared_subscriptions = if deferred_subscriptions {
        None
    } else {
        let (store, diagnostics) = subscription_inputs.take().unwrap();
        Some(prepare_startup_subscriptions(&mut config, store, diagnostics).await?)
    };

    // The old instance owns queue 320 until this lock is released. Check
    // NFQUEUE only after the handoff so a transient busy result cannot turn
    // a healthy restart into a permanently degraded process.
    let nfqueue_unavailable = prepare_nfqueue_startup(&mut config, mock_mode);
    #[cfg(feature = "ebpf")]
    let nfqueue_prebind =
        (!mock_mode && !platform::is_android_host() && config.global().nfqueue_enable)
            .then(|| {
                std::thread::Builder::new()
                    .name("honk-nfq-prep".into())
                    .spawn(honk_nfqueue::NfqueueService::prepare)
                    .ok()
            })
            .flatten();
    #[cfg(feature = "native-api")]
    let native_enabled = config.experimental.native_api.enabled;
    #[cfg(feature = "ebpf")]
    let (startup_tproxy_port, startup_lan_interface, startup_wan_interface) = (
        config.global().tproxy_port,
        config.global().lan_interface.clone(),
        config.global().wan_interface.clone(),
    );
    let startup_tproxy_mark = config.global().tproxy_mark;
    #[cfg(all(feature = "ebpf", not(target_os = "android")))]
    if let Some(tx) = daens_cfg_tx {
        let _ = tx.send((startup_tproxy_mark, startup_tproxy_port));
    }
    let mut deferred_config = None;
    let control_plane_prep = if !mock_mode && prepared_subscriptions.is_some() {
        // A task spawned here waits in this worker's LIFO slot, which no other
        // worker steals, until the synchronous eBPF startup below yields.
        let runtime = tokio::runtime::Handle::current();
        let prep = prepare_control_plane_inputs(config, dns_socket_budget.clone(), resource_budget);
        Some(tokio::task::spawn_blocking(move || runtime.block_on(prep)))
    } else {
        deferred_config = Some(config);
        None
    };

    #[cfg(feature = "ebpf")]
    let mut interface_handoff = None;
    let ebpf_backend: Box<dyn ebpf::EbpfBackend> = if cli.mock_ebpf {
        #[cfg(feature = "ebpf")]
        {
            _dae0_guard = None;
        }
        info!("Using mock eBPF backend");
        Box::new(ebpf::mock::MockEbpfBackend::new())
    } else {
        #[cfg(feature = "ebpf")]
        {
            let bpf_object_bytes = bpf_object_bytes
                .as_deref()
                .expect("real eBPF startup has phase-0 object bytes");
            #[cfg(target_os = "android")]
            let (guard, dae0_setup) = {
                let (guard, dae0_setup) = daens::create_dae0_link()?;
                info!(
                    "dae0 link created before eBPF load (ifindex={})",
                    dae0_setup.ifindex()
                );
                daens_setup_task = Some(std::thread::spawn(move || {
                    daens::setup_daens_namespace(startup_tproxy_mark, startup_tproxy_port)
                }));
                (guard, dae0_setup)
            };
            #[cfg(target_os = "android")]
            {
                _dae0_guard = Some(guard);
            }
            #[cfg(not(target_os = "android"))]
            let dae0_source = daens::Dae0Source::Pending(
                _dae0_guard
                    .as_mut()
                    .expect("real eBPF startup initialized pending dae0 guard"),
            );
            #[cfg(target_os = "android")]
            let dae0_source = daens::Dae0Source::Ready(&dae0_setup);
            let (backend, handoff) = ebpf::real::start_interfaces_with_btf(
                bpf_object_bytes,
                &cli.bpf_pin_root,
                startup_tproxy_port,
                dae0_source,
                &startup_lan_interface,
                &startup_wan_interface,
                &degradations,
                ebpf::interface::read_topology,
                btf_preload,
                daens_setup_task.take(),
                Some(honk_config::paths::data_dir()),
            )
            .await?;
            interface_handoff = Some(handoff);

            Box::new(backend)
        }
        #[cfg(not(feature = "ebpf"))]
        {
            info!("eBPF feature not compiled in, using mock backend");
            Box::new(ebpf::mock::MockEbpfBackend::new())
        }
    };
    #[cfg(feature = "ebpf")]
    let mut ebpf_backend = ebpf_backend;

    let (state_db, deferred_subscriptions_store) = if let Some((task, spec)) = deferred_state_claim
    {
        let (opened_db, state_reset) = task
            .join()
            .map_err(|_| anyhow::anyhow!("state database loader thread panicked"))??;
        let claimed = claim_state_with_spec(
            opened_db,
            state_reset,
            &spec,
            honk_config::paths::data_dir(),
            subscription::legacy_store_roots(),
            &degradations,
        );
        (claimed.state_db, claimed.subscriptions)
    } else {
        (state_db, None)
    };

    // First-fetch tasks may outlive the startup grace period. The Android
    // registrar must therefore exist before any subscription opens a socket.
    let (mut subscription_supervisor, startup_diagnostics) =
        if let Some(mut prepared) = prepared_subscriptions.take() {
            if deferred_subscriptions_store.is_some() {
                prepared.0.set_store(deferred_subscriptions_store);
            }
            prepared
        } else {
            let (store, diagnostics) = subscription_inputs.take().unwrap();
            let store = deferred_subscriptions_store.or(store);
            let cfg = deferred_config
                .as_mut()
                .expect("deferred subscriptions retain mutable startup config");
            prepare_startup_subscriptions(cfg, store, diagnostics).await?
        };

    if !mock_mode {
        #[cfg(feature = "ebpf")]
        {
            // Attach dae0_ingress on dae0 in the host namespace, then ensure the
            // concurrent daens namespace setup succeeded before attaching sk_lookup
            // and dae0peer_ingress inside daens.
            ebpf_backend.attach_dae0_programs()?;
            info!("dae0 programs attached");

            if let Some(handle) = daens_setup_task.take() {
                handle
                    .join()
                    .map_err(|_| anyhow::anyhow!("daens namespace setup thread panicked"))??;
            }
            info!("dae0peer configured in daens netns");

            // Attach the sk_lookup program in daens (scoped switch inside
            // the backend).  It overrides socket selection for proxy-bound
            // packets arriving on dae0peer and delivers them to the TPROXY
            // listener while keeping the original destination intact.
            ebpf_backend.attach_sk_lookup()?;
            info!("tproxy_sk_lookup attached in daens");

            // Attach the dae0peer TC ingress program (scoped switch inside
            // the backend).  It uses bpf_sk_assign() to hand proxy-bound
            // packets to the transparent listener socket while preserving
            // the original destination.
            ebpf_backend.attach_dae0peer_ingress()?;
            info!("dae0peer_ingress attached in daens");
        }
    } else {
        info!("Skipping real interface binding (mock mode)");
    }

    // We follow Go dae-core: no global iptables PREROUTING rules. Proxy-bound
    // traffic is selected by the LAN ingress TC eBPF program and redirected to
    // the dae0 link; dae0peer_ingress / tproxy_sk_lookup in daens then assign
    // it (bpf_sk_assign) to the TPROXY listener sockets bound inside daens.
    // Accepted connections are handled on host-netns worker threads, and
    // replies to the client egress dae0peer and take the host dae0_ingress
    // rewrite path. Direct traffic bypasses userspace.
    if !mock_mode {
        info!(
            "Using eBPF TC redirect datapath (tproxy_mark=0x{:x})",
            startup_tproxy_mark
        );
    } else {
        info!("Skipping eBPF datapath setup (mock mode)");
    }

    let prep_wait = std::time::Instant::now();
    let prepared_cp = match control_plane_prep {
        Some(handle) => handle
            .await
            .map_err(|error| anyhow::anyhow!("control-plane preparation panicked: {error}"))??,
        None => {
            prepare_control_plane_inputs(
                deferred_config.expect("startup config available for control-plane prep"),
                dns_socket_budget,
                resource_budget,
            )
            .await?
        }
    };
    info!(
        wait_ms = format_args!("{:.1}", prep_wait.elapsed().as_secs_f64() * 1000.0),
        "Control-plane preparation joined"
    );
    ebpf::record_pname_routing(prepared_cp.router(), ebpf_backend.as_ref(), &degradations);
    let dns_upstream_pool = prepared_cp.dns_upstream_pool();
    let finish_started = std::time::Instant::now();
    let mut control_plane = control::ControlPlane::finish_with_ebpf(
        prepared_cp,
        ebpf_backend,
        Arc::clone(&degradations),
    )?;
    honk_outbound::bootstrap::set_node_host_resolver(Some(dns::node_host::resolver(
        &control_plane.dns_service(),
    )));
    if nfqueue_unavailable {
        control_plane
            .startup_downgrades()
            .record_nfqueue_unavailable();
    }
    #[cfg(feature = "native-api")]
    if native_enabled {
        let bridge = native_api_bridge.as_deref().ok_or_else(|| {
            anyhow::anyhow!(
                "experimental.native_api.enabled is true, but no native-api bridge was registered"
            )
        })?;
        bridge.attach_observation(&mut control_plane).await;
    }
    control_plane
        .install_startup_diagnostics(startup_diagnostics)
        .await;
    control_plane.set_log_file_override(cli.log_file.clone(), log_file_path);
    #[cfg(feature = "ebpf")]
    control_plane.set_nfqueue_prebind(nfqueue_prebind);
    #[cfg(feature = "ebpf")]
    control_plane.set_iface_watcher(interface_handoff.map(|handoff| {
        ebpf::real::IfaceWatcher::spawn(
            control_plane.ebpf_handle(),
            control_plane.config_handle(),
            control_plane.command_sender(),
            || control::ControlCommand::NetworkChanged,
            Arc::clone(&degradations),
            handoff,
        )
    }));

    // Wire GroupManager into DNS outbound selection (Selector/URLTest/…).
    dns_upstream_pool.set_group_manager(Some(control_plane.group_manager()));
    dns_upstream_pool.set_traffic_router(Some(control_plane.traffic_router()));
    info!(
        finish_ms = format_args!("{:.1}", finish_started.elapsed().as_secs_f64() * 1000.0),
        "DNS upstream pool attached to SharedGroupManager + traffic Router"
    );
    let wiring_started = std::time::Instant::now();

    // Runtime state (selector choices, clash mode): with
    // `experimental.cache_file` enabled, imports a legacy cache.db, restores
    // Selector choices, and wires change persistence into the group manager.
    control_plane
        .init_cache_db(state_db.clone(), Some(legacy_cache))
        .await;

    #[cfg(feature = "tailscale")]
    let tailscale_manager = {
        let config_handle = control_plane.config_handle();
        let cfg = config_handle.read().await;
        if !cfg.has_tailscales() {
            None
        } else {
            let alive = control_plane.alive_set();
            let shared_outbounds = download_route::SharedOutbounds {
                router: control_plane.traffic_router(),
                config: Arc::clone(&config_handle),
                group_manager: control_plane.group_manager(),
                proxy_registry: control_plane.proxy_registry(),
                runtime_registry: control_plane.runtime_registry(),
            };
            let manager = tailscale::TailscaleManager::start_all_with_outbounds(
                &cfg,
                state_db.clone(),
                Some(shared_outbounds),
                Arc::new(move |_| {
                    alive.notify_policy_change();
                }),
            )
            .await?;
            manager.register_outbounds(&control_plane.proxy_registry());
            dns_upstream_pool.sync_tailscale_handles(|host| manager.get(host));
            drop(cfg);
            control_plane.set_tailscale_manager(Arc::clone(&manager));
            Some(manager)
        }
    };
    // The initial runtime owns the pool now; keeping this handle would pin the
    // startup traffic router snapshot after that runtime retires.
    drop(dns_upstream_pool);

    let box_rt = {
        let config_handle = control_plane.config_handle();
        let cfg_snapshot = config_handle.read().await.clone();
        let has_server_work = {
            #[cfg(feature = "server")]
            {
                let has_tailscale_endpoints = {
                    #[cfg(feature = "tailscale")]
                    {
                        tailscale_manager.is_some() && cfg_snapshot.has_tailscales()
                    }
                    #[cfg(not(feature = "tailscale"))]
                    {
                        false
                    }
                };
                let has_non_ts_endpoints = cfg_snapshot
                    .endpoints
                    .iter()
                    .any(|e| e.kind != honk_config::endpoint::EndpointType::Tailscale);
                let has_userspace_inbounds = cfg_snapshot
                    .inbounds
                    .iter()
                    .any(|i| i.kind != honk_config::inbound::InboundType::Ebpf);
                has_userspace_inbounds
                    || has_non_ts_endpoints
                    || has_tailscale_endpoints
            }
            #[cfg(not(feature = "server"))]
            {
                false
            }
        };
        if !has_server_work
            && cfg_snapshot.subscriptions.is_empty()
            && cfg_snapshot.services.is_empty()
            && cfg_snapshot.certificate_providers.is_empty()
        {
            None
        } else {
            let mut rt = box_runtime::BoxRuntime::from_config(&cfg_snapshot)?;
            for sub in &cfg_snapshot.subscriptions {
                if !sub.name.trim().is_empty() {
                    let _ = rt.providers.register(Arc::new(
                        box_runtime::SubscriptionProviderAdapter::new(
                            sub.name.clone(),
                            sub.url.clone(),
                        ),
                    ));
                }
            }
            #[cfg(feature = "server")]
            if has_server_work {
                let shared_outbounds = download_route::SharedOutbounds {
                    router: control_plane.traffic_router(),
                    config: Arc::clone(&config_handle),
                    group_manager: control_plane.group_manager(),
                    proxy_registry: control_plane.proxy_registry(),
                    runtime_registry: control_plane.runtime_registry(),
                };
                let non_ts_endpoints: Vec<_> = cfg_snapshot
                    .endpoints
                    .iter()
                    .filter(|e| e.kind != honk_config::endpoint::EndpointType::Tailscale)
                    .cloned()
                    .collect();
                #[cfg_attr(not(feature = "tailscale"), allow(unused_mut))]
                let mut ep_mgr =
                    honk_endpoint::EndpointManager::from_configs(&non_ts_endpoints)?;
                #[cfg(feature = "tailscale")]
                if let Some(ts_mgr) = &tailscale_manager {
                    for ts in cfg_snapshot.tailscales() {
                        if let Some(handle) = ts_mgr.get(&ts.name)
                            && ep_mgr.get(&ts.name).is_none()
                        {
                            let ep = honk_endpoint::TailscaleEndpoint::new(
                                honk_config::endpoint::EndpointConfig::from_tailscale(ts.clone()),
                            );
                            ep.attach_handle(handle);
                            let _ = ep_mgr.register(Arc::new(ep));
                        }
                    }
                }
                let ep_mgr = Arc::new(ep_mgr);
                let router: Arc<dyn honk_inbound::InboundRouter> = Arc::new(
                    inbound::CoreInboundRouter::new(shared_outbounds)
                        .with_dns_service(control_plane.dns_service())
                        .with_endpoints(Arc::clone(&ep_mgr))
                        .with_connection_tracker(control_plane.connection_tracker()),
                );
                let userspace_inbounds: Vec<_> = cfg_snapshot
                    .inbounds
                    .iter()
                    .filter(|i| i.kind != honk_config::inbound::InboundType::Ebpf)
                    .cloned()
                    .collect();
                if !userspace_inbounds.is_empty() {
                    rt.register_component(Arc::new(box_runtime::InboundComponent::new(
                        userspace_inbounds,
                        Arc::clone(&router),
                    )));
                }
                if !ep_mgr.is_empty() {
                    rt.register_component(Arc::new(box_runtime::EndpointComponent::new(
                        Arc::clone(&ep_mgr),
                        Arc::clone(&router),
                    )));
                }
            }
            rt.start().await?;
            Some(rt)
        }
    };

    #[cfg(feature = "clash-api")]
    let clash_cfg = control_plane
        .config_handle()
        .read()
        .await
        .experimental
        .clash_api
        .clone();
    let clash_modes: std::sync::Arc<[String]> = control_plane
        .config_handle()
        .read()
        .await
        .experimental
        .clash_api
        .effective_modes()
        .into();
    let native_mode = cfg!(feature = "native-api")
        && control_plane
            .config_handle()
            .read()
            .await
            .experimental
            .native_api
            .enabled;
    let mode_value = match native_mode {
        #[cfg(feature = "native-api")]
        true => mode::ModeState::native(clash_modes.clone()),
        #[cfg(not(feature = "native-api"))]
        true => unreachable!("native mode needs the native-api feature"),
        false => {
            let mode_db = control_plane.mode_db();
            #[cfg(feature = "clash-api")]
            let mode =
                startup_clash_mode(mode_db.as_deref(), &clash_modes, &clash_cfg.default_mode);
            #[cfg(not(feature = "clash-api"))]
            let mode = "Rule".to_owned();
            let (default_selection, valid_global_selections) = {
                let config = control_plane.config_handle();
                let config = config.read().await;
                let selections = config
                    .groups
                    .iter()
                    .map(|group| group.name.clone())
                    .chain(config.nodes.iter().map(|node| node.name.clone()))
                    .collect::<Vec<_>>();
                (selections.first().cloned().unwrap_or_default(), selections)
            };
            let global_selection = mode_db
                .as_ref()
                .and_then(|db| db.load_clash_global())
                .filter(|selection| {
                    valid_global_selections
                        .iter()
                        .any(|valid| valid == selection)
                })
                .unwrap_or(default_selection);
            mode::ModeState::with_modes(clash_modes.clone(), &mode, global_selection)
        }
    };
    let mode_state: mode::SharedModeState =
        std::sync::Arc::new(parking_lot::RwLock::new(mode_value));
    control_plane.set_mode_state(mode_state.clone());
    if let Err(error) = control_plane.start_datapath_flags_coordinator() {
        return Err(abort_startup(&mut control_plane, subscription_supervisor, error).await);
    }

    #[cfg(feature = "native-api")]
    let native_started = if native_enabled {
        let bridge = native_api_bridge.as_deref().ok_or_else(|| {
            anyhow::anyhow!(
                "experimental.native_api.enabled is true, but no native-api bridge was registered"
            )
        })?;
        if let Err(error) = bridge
            .start_listener(&mut control_plane, started_at, started, engine_level)
            .await
        {
            return Err(abort_startup(&mut control_plane, subscription_supervisor, error).await);
        }
        true
    } else {
        false
    };

    #[cfg(not(feature = "clash-api"))]
    anyhow::ensure!(
        control_plane
            .config_handle()
            .read()
            .await
            .experimental
            .clash_api
            .external_controller
            .trim()
            .is_empty(),
        "experimental.clash_api.external_controller is configured, but this build was compiled without the clash-api feature"
    );

    // Starts only when external_controller is configured; bind/parse
    // failures are logged and never abort startup.
    #[cfg(feature = "clash-api")]
    let mut clash_api_component: Option<Arc<dyn honk_adapter::Lifecycle>> = None;
    #[cfg(feature = "clash-api")]
    if !clash_cfg.external_controller.is_empty() {
        let external_ui = if clash_cfg.external_ui.is_empty() {
            String::new()
        } else {
            honk_config::paths::resolve_dependency_path(&clash_cfg.external_ui)
                .to_string_lossy()
                .into_owned()
        };
        // A bare ":port" listens on all IPv4 interfaces.
        let listen_str = if clash_cfg.external_controller.starts_with(':') {
            format!("0.0.0.0{}", clash_cfg.external_controller)
        } else {
            clash_cfg.external_controller.clone()
        };
        match listen_str.parse::<std::net::SocketAddr>() {
            Ok(listen) => {
                let factory = clash_api_factory.ok_or_else(|| {
                    anyhow::anyhow!(
                        "experimental.clash_api.external_controller is configured, but no Clash API constructor was registered"
                    )
                })?;
                let connection_tracker = control_plane.connection_tracker();
                let ready_rx = control_plane.subscribe_clash_api_ready();
                let component = factory(ClashApiLaunch {
                    listen,
                    ready_rx,
                    diagnostics: control_plane.diagnostics_handle(),
                    config: control_plane.config_handle(),
                    stats: control_plane.stats_handle(),
                    alive_set: control_plane.alive_set(),
                    group_manager: control_plane.group_manager(),
                    cache_db: control_plane.cache_db(),
                    connection_tracker,
                    proxy_registry: control_plane.proxy_registry(),
                    runtime_registry: control_plane.runtime_registry(),
                    mode_state,
                    datapath_flags: control_plane
                        .datapath_flags_handle()
                        .expect("datapath flags writer started above"),
                    control: Some(control_plane.control_client()),
                    ui_download: control_plane.ui_download_handle(),
                    secret: clash_cfg.secret.clone(),
                    connection_pool: control_plane.connection_pool(),
                    external_ui,
                    router: control_plane.traffic_router(),
                    log_handle: clash_log_handle.clone(),
                    dns_service: control_plane.dns_service(),
                })?;
                component.start(honk_adapter::StartStage::Initialize).await?;
                component.start(honk_adapter::StartStage::Start).await?;
                clash_api_component = Some(component);
            }
            Err(error) => {
                warn!(
                    "invalid clash_api external_controller '{}': {}",
                    clash_cfg.external_controller, error
                );
            }
        }
    }

    info!(
        wiring_ms = format_args!("{:.1}", wiring_started.elapsed().as_secs_f64() * 1000.0),
        "Starting control plane listeners and accept loop"
    );

    let cmd_tx = control_plane.command_sender();

    let updater_outbounds = download_route::SharedOutbounds {
        router: control_plane.traffic_router(),
        config: control_plane.config_handle(),
        group_manager: control_plane.group_manager(),
        proxy_registry: control_plane.proxy_registry(),
        runtime_registry: control_plane.runtime_registry(),
    };
    subscription_supervisor.route_through(updater_outbounds.clone());
    subscription_supervisor.start(cmd_tx.clone());
    let _rule_set_updater_handle =
        rule_set_remote::spawn_rule_set_updater(updater_outbounds, cmd_tx.clone());
    #[cfg(feature = "native-api")]
    control_plane.attach_subscriptions(subscription_supervisor.handle());
    let reload_subscription_supervisor = subscription_supervisor.handle();
    #[cfg(feature = "native-api")]
    let native_configuration = if native_started {
        match native_api_bridge.as_deref() {
            Some(bridge) => Some(
                bridge
                    .start_configuration(
                        &mut control_plane,
                        native_sources,
                        &cli.config,
                        cmd_tx.clone(),
                        reload_subscription_supervisor.clone(),
                    )
                    .await,
            ),
            None => None,
        }
    } else {
        None
    };

    // SIGHUP handler: reload configuration from disk and push it to the
    // control plane without interrupting established connections.
    let config_path = cli.config.clone();
    let reload_tx = cmd_tx.clone();
    let mut activation =
        configuration::Activation::new(reload_tx.clone(), reload_subscription_supervisor);
    let sighup_handle = tokio::spawn(async move {
        let mut sighup = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        {
            Ok(s) => s,
            Err(e) => {
                warn!("failed to register SIGHUP handler: {}", e);
                return;
            }
        };
        let mut request_id = 0u64;
        loop {
            sighup.recv().await;
            request_id = request_id.wrapping_add(1).max(1);
            info!("SIGHUP reload request {request_id} received");
            #[cfg(feature = "native-api")]
            if let Some(service) = &native_configuration {
                if service.request_sighup().is_err() {
                    warn!("SIGHUP reload coordinator is unavailable or busy");
                }
                continue;
            }
            let mut diagnostics = Vec::new();
            let result = load_operator_config(
                config_path.to_str().unwrap_or("/etc/honk/config.json"),
                &mut diagnostics,
            );
            report_detailed_diagnostics(&diagnostics);
            match result {
                Ok(mut new_config) => {
                    new_config.ensure_builtin_nodes();
                    match activation
                        .activate(configuration::ActivationRequest {
                            candidate: new_config,
                            diagnostics,
                            #[cfg(feature = "native-api")]
                            sources: None,
                            #[cfg(feature = "native-api")]
                            expected_group_revision: None,
                            #[cfg(feature = "native-api")]
                            deferred_provider: None,
                        })
                        .await
                    {
                        Ok(_) | Err(configuration::ActivationFailure::Rejected) => {}
                        Err(configuration::ActivationFailure::Degraded(generation)) => {
                            warn!(generation, "SIGHUP reload committed with degraded datapath");
                        }
                        Err(configuration::ActivationFailure::Reconciliation(generation)) => {
                            error!(generation, "SIGHUP reload worker reconciliation failed");
                            break;
                        }
                        Err(failure) => {
                            error!(?failure, "SIGHUP reload request {request_id} failed");
                            let _ = reload_tx.send(control::ControlCommand::Shutdown).await;
                            break;
                        }
                    }
                }
                Err(error) => {
                    warn!("SIGHUP reload request {request_id} rejected: {error}")
                }
            }
        }
    });

    let shutdown_intent = control_plane.shutdown_intent();
    let sig_handle = tokio::spawn(async move {
        // The shell may start us with SIGINT/SIGTERM ignored (e.g. background
        // job). Reset them to the default disposition so tokio can install its
        // own handlers.
        unsafe {
            libc::signal(libc::SIGINT, libc::SIG_DFL);
            libc::signal(libc::SIGTERM, libc::SIG_DFL);
        }

        let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
            .expect("failed to register SIGINT handler");
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to register SIGTERM handler");

        tokio::select! {
            _ = sigint.recv() => {
                info!("Received SIGINT, shutting down...");
            }
            _ = sigterm.recv() => {
                info!("Received SIGTERM, shutting down...");
            }
        }
        shutdown_intent.store(true, std::sync::atomic::Ordering::Release);
        let _ = cmd_tx.send(control::ControlCommand::Shutdown).await;
    });

    // Under a service manager nobody is at a terminal to press it.
    if std::io::IsTerminal::is_terminal(&std::io::stdin())
        || std::io::IsTerminal::is_terminal(&std::io::stdout())
    {
        info!("honk-core is running. Press Ctrl+C to stop.");
    } else {
        info!("honk-core is running.");
    }
    let control_result = control_plane.run().await;
    #[cfg(feature = "native-api")]
    if let Some(bridge) = native_api_bridge.as_deref() {
        bridge.shutdown(&control_plane, control_result.is_err()).await;
    } else if control_result.is_err() {
        control_plane.publish_phase(control::EnginePhase::Failed);
    }

    // Signal systemd that we're stopping (Type=notify)
    #[cfg(target_os = "linux")]
    let _ = libsystemd::daemon::notify(false, &[libsystemd::daemon::NotifyState::Stopping]);

    sig_handle.abort();
    sighup_handle.abort();
    let _ = sig_handle.await;
    let _ = sighup_handle.await;
    let subscription_result = subscription_supervisor.shutdown().await;
    #[cfg(feature = "clash-api")]
    if let Some(component) = clash_api_component.take() {
        let _ = component.close().await;
    }
    if let Some(rt) = box_rt {
        let _ = rt.close().await;
    }
    #[cfg(feature = "tailscale")]
    if let Some(manager) = &tailscale_manager {
        manager.shutdown().await;
    }
    info!("honk-core stopped");

    control_result?;
    anyhow::ensure!(
        subscription_result? == 0,
        "subscription tasks remained after shutdown"
    );
    Ok(())
}


#[cfg(test)]
mod startup_lifecycle_tests;
