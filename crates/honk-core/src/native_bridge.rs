//! Zero-HTTP-dependency bridge between `honk-core`'s Unix gateway runtime and
//! the Native API control-plane implementation (`honk-native-api`).

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Instant, SystemTime};

use async_trait::async_trait;
use honk_config::Config;
use honk_config::diagnostic::DetailedDiagnostic;
use tokio::sync::mpsc;
use tracing_subscriber::{EnvFilter, Layer, Registry, reload};

use crate::configuration::SourceUpdate;
use crate::control::{ControlCommand, ControlPlane};
use honk_provider::subscription::SubscriptionSupervisorHandle;

type Reload = Box<dyn Fn(Option<&str>) + Send + Sync>;

/// The console and file filters, which a runtime `log.level` replaces until
/// the next activation restores the startup filters, `RUST_LOG` included.
#[derive(Default)]
pub struct EngineLevel {
    reloads: Vec<Reload>,
    current: parking_lot::Mutex<Option<String>>,
}

impl EngineLevel {
    pub fn push<S: 'static>(&mut self, handle: reload::Handle<EnvFilter, S>, startup: EnvFilter) {
        let warned = AtomicBool::new(false);
        self.reloads.push(Box::new(move |level| {
            let filter = level.map_or_else(
                || startup.clone(),
                |level| EnvFilter::new(format!("{level},{}", crate::logging::QUIET_LOG_TARGETS)),
            );
            if let Err(error) = handle.reload(filter)
                && !warned.swap(true, Ordering::Relaxed)
            {
                tracing::warn!(
                    %error,
                    "runtime log.level could not replace a console or file log filter"
                );
            }
        }));
    }

    pub fn set(&self, level: Option<&str>) {
        let mut current = self.current.lock();
        if current.as_deref() == level {
            return;
        }
        *current = level.map(str::to_owned);
        for reload in &self.reloads {
            reload(level);
        }
    }
}

/// Configuration and captured sources opened from the Native API SQLite store.
pub struct NativeDbStartup {
    pub config: Config,
    pub sources: SourceUpdate,
    pub state: Arc<honk_provider::state::StateDb>,
    pub entry: std::path::PathBuf,
}

/// Opaque SIGHUP forwarding handle returned by [`NativeApiBridge::start_configuration`].
#[derive(Clone)]
pub struct NativeSighupHandle {
    trigger: Arc<dyn Fn() -> Result<(), ()> + Send + Sync>,
}

impl NativeSighupHandle {
    pub fn new(trigger: impl Fn() -> Result<(), ()> + Send + Sync + 'static) -> Self {
        Self {
            trigger: Arc::new(trigger),
        }
    }

    #[allow(clippy::result_unit_err)]
    pub fn request_sighup(&self) -> Result<(), ()> {
        (self.trigger)()
    }
}

/// Lifecycle and startup bridge for the Unix gateway Native API.
#[async_trait]
pub trait NativeApiBridge: Send + Sync {
    /// Open `--store db`, returning the admitted startup configuration and sources.
    fn open_db(
        &self,
        entry: &Path,
        data_dir: &Path,
        diagnostics: &mut Vec<DetailedDiagnostic>,
    ) -> anyhow::Result<NativeDbStartup>;

    /// Persist any pending startup revision record opened by [`Self::open_db`].
    fn record_db(&self) -> anyhow::Result<()>;

    /// Export the active configuration revision from the Native API SQLite store.
    fn export_db(&self, data_dir: &Path, with_secrets: bool) -> anyhow::Result<String>;

    /// Export the active configuration revision from the Native API SQLite store to `out`.
    fn export_db_to(&self, data_dir: &Path, out: &Path, with_secrets: bool) -> anyhow::Result<()>;

    /// Build the tracing subscriber layer that feeds the Native API log stream.
    fn tracing_layer(&self) -> Box<dyn Layer<Registry> + Send + Sync>;

    /// Build and attach the Native API observation owner to `control_plane`.
    async fn attach_observation(&self, control_plane: &mut ControlPlane);

    /// Bind and start the Native API (and optional standalone MCP) HTTP listener.
    async fn start_listener(
        &self,
        control_plane: &mut ControlPlane,
        started_at: SystemTime,
        started: Instant,
        engine_level: EngineLevel,
    ) -> anyhow::Result<()>;

    /// Attach providers and start the Native API configuration coordinator.
    async fn start_configuration(
        &self,
        control_plane: &mut ControlPlane,
        sources: Option<SourceUpdate>,
        config_path: &Path,
        commands: mpsc::Sender<ControlCommand>,
        subscriptions: SubscriptionSupervisorHandle,
    ) -> NativeSighupHandle;

    /// Stop the configuration coordinator, publish failure if needed, and stop listeners.
    async fn shutdown(&self, control_plane: &ControlPlane, failed: bool);
}
