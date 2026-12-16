//! One mode/target owner for routing and composed datapath flags.
//! Native-enabled processes use transient identities; legacy Clash-only
//! processes continue restoring and persisting their name-based selection.

use std::sync::Arc;

#[cfg(unix)]
use anyhow::Context;
#[cfg(unix)]
type SharedEbpfBackend = Arc<tokio::sync::RwLock<Box<dyn crate::ebpf::EbpfBackend>>>;

/// Shared outbound mode; native targets retain identity rather than display names.
#[derive(Debug, Clone)]
pub struct ModeState {
    /// Canonical clash mode: a built-in (`Rule`, `Global`, `Direct`) or the
    /// declared spelling of a custom mode.
    pub mode: String,
    /// Index of `mode` in `modes`; published in `DATAPATH_FLAGS_MAP` and
    /// compared by `clash_mode(...)` in both routers.
    pub mode_id: u8,
    /// Effective mode list, fixed for the process (`mode_list` is restart-required).
    modes: Arc<[String]>,
    pub(crate) selection: Selection,
    #[cfg(feature = "native-api")]
    pub(crate) source: ModeSource,
}

/// The GLOBAL selection: a persisted name for legacy Clash-only processes, a
/// transient identity when native is enabled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Selection {
    Name(String),
    #[cfg(feature = "native-api")]
    Target(Option<ModeTarget>),
}

/// Shared routing snapshot, published only through [`DatapathFlagsHandle`].
pub type SharedModeState = Arc<parking_lot::RwLock<ModeState>>;

/// The mode ID last written to `DATAPATH_FLAGS_MAP`. DNS request routing reads
/// it per query because its many entry points hold no `ModeState`; one process
/// has one flags writer and a restart-fixed mode list.
static PUBLISHED_MODE_ID: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

pub(crate) fn published_mode_id() -> u8 {
    PUBLISHED_MODE_ID.load(std::sync::atomic::Ordering::Relaxed)
}

fn publish_mode(slot: &SharedModeState, mode: ModeState) {
    PUBLISHED_MODE_ID.store(mode.mode_id, std::sync::atomic::Ordering::Relaxed);
    *slot.write() = mode;
}

#[cfg(feature = "native-api")]
#[cfg_attr(not(any(feature = "clash-api", test)), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ModeTarget {
    Node { id: uuid::Uuid, name: String },
    Group { id: String, name: String },
}

#[cfg(feature = "native-api")]
impl ModeTarget {
    #[cfg(any(feature = "clash-api", test))]
    pub(crate) fn from_name(
        name: &str,
        config: &honk_config::Config,
        groups: &std::collections::HashMap<String, String>,
    ) -> Option<Self> {
        let mut nodes = config.nodes.iter().filter(|node| node.name == name);
        let node = nodes.next();
        let group = groups.get(name);
        if nodes.next().is_some() || (node.is_some() && group.is_some()) {
            return None;
        }
        match (node, group) {
            (Some(node), None) => Some(Self::Node {
                id: node.id,
                name: node.name.clone(),
            }),
            (None, Some(id)) => Some(Self::Group {
                id: id.clone(),
                name: name.to_owned(),
            }),
            _ => None,
        }
    }

    fn name(&self) -> &str {
        match self {
            Self::Node { name, .. } | Self::Group { name, .. } => name,
        }
    }

    fn present(
        &self,
        config: &honk_config::Config,
        groups: &std::collections::HashMap<String, String>,
    ) -> bool {
        match self {
            Self::Node { id, .. } => config.nodes.iter().any(|node| node.id == *id),
            Self::Group { id, name } => groups.get(name) == Some(id),
        }
    }
}

#[cfg(feature = "native-api")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ModeSource {
    Config,
    Runtime,
}

#[cfg(feature = "native-api")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ModeOverride {
    Unchanged,
    Direct,
    Block,
    Node(uuid::Uuid),
    Group(String),
}

impl ModeState {
    /// Create a state over the built-in modes; an unrecognized `mode` falls back to `Rule`.
    pub fn new(mode: &str, global_selection: impl Into<String>) -> Self {
        Self::with_modes(
            crate::routing::builtin_clash_modes().into(),
            mode,
            global_selection,
        )
    }

    /// Create a state over the effective mode list `modes`; an unrecognized
    /// `mode` falls back to `Rule`.
    pub fn with_modes(
        modes: Arc<[String]>,
        mode: &str,
        global_selection: impl Into<String>,
    ) -> Self {
        let mut state = Self {
            mode: "Rule".to_owned(),
            mode_id: 0,
            modes,
            selection: Selection::Name(global_selection.into()),
            #[cfg(feature = "native-api")]
            source: ModeSource::Config,
        };
        if let Some((name, id)) = state.resolve(mode) {
            (state.mode, state.mode_id) = (name, id);
        }
        state
    }

    #[cfg(feature = "native-api")]
    pub(crate) fn native(modes: Arc<[String]>) -> Self {
        Self {
            selection: Selection::Target(None),
            ..Self::with_modes(modes, "Rule", "")
        }
    }

    /// The effective mode list (`mode-list` in the Clash API).
    pub fn modes(&self) -> &[String] {
        &self.modes
    }

    /// Canonical spelling and id of `mode` in this state's mode list,
    /// ASCII case-insensitive (`"global"` → `"Global"`).
    pub fn resolve(&self, mode: &str) -> Option<(String, u8)> {
        let id = honk_config::experimental::clash_mode_id(&self.modes, mode)?;
        Some((self.modes[usize::from(id)].clone(), id))
    }

    fn set(&mut self, (mode, id): (String, u8)) {
        (self.mode, self.mode_id) = (mode, id);
    }

    #[cfg(all(feature = "userspace", feature = "clash-api"))]
    pub(crate) fn set_mode_str(&mut self, mode: &str) -> bool {
        if let Some(resolved) = self.resolve(mode) {
            self.set(resolved);
            true
        } else {
            false
        }
    }

    #[cfg(all(feature = "userspace", feature = "clash-api"))]
    pub(crate) fn set_global_name(&mut self, name: String) {
        self.selection = Selection::Name(name);
    }

    #[cfg(feature = "native-api")]
    pub(crate) fn is_native(&self) -> bool {
        matches!(self.selection, Selection::Target(_))
    }

    /// Clash GLOBAL display name; native routing uses the target, never this name.
    pub fn global_selection(&self) -> &str {
        match &self.selection {
            Selection::Name(name) => name,
            #[cfg(feature = "native-api")]
            Selection::Target(target) => target.as_ref().map_or("", ModeTarget::name),
        }
    }

    /// Call with the accepted config and catalog under the config read barrier.
    /// The returned node identity must remain typed through candidate selection.
    #[cfg(feature = "native-api")]
    pub(crate) fn native_override(
        &self,
        outbound: &str,
        must: bool,
        config: &honk_config::Config,
        groups: &std::collections::HashMap<String, String>,
    ) -> ModeOverride {
        let Selection::Target(target) = &self.selection else {
            return ModeOverride::Unchanged;
        };
        if must || outbound == "block" || self.is_rule_like() {
            return ModeOverride::Unchanged;
        }
        if self.is_direct() {
            return ModeOverride::Direct;
        }
        match target
            .as_ref()
            .filter(|target| target.present(config, groups))
        {
            Some(ModeTarget::Node { id, .. }) => ModeOverride::Node(*id),
            Some(ModeTarget::Group { name, .. }) => ModeOverride::Group(name.clone()),
            None => ModeOverride::Block,
        }
    }

    /// Whether the current mode is `Direct`.
    pub fn is_direct(&self) -> bool {
        self.mode_id == 2
    }

    /// Whether the current mode is `Rule`.
    pub fn is_rule(&self) -> bool {
        self.mode_id == 0
    }

    /// Whether the current mode is `Global`.
    pub fn is_global(&self) -> bool {
        self.mode_id == 1
    }

    /// `Rule` or a custom mode: the mode override is the identity, so the
    /// eBPF datapath may offload non-`must` `direct` flows (subject to the
    /// domain-rule constraint).
    pub fn is_rule_like(&self) -> bool {
        !self.is_global() && !self.is_direct()
    }

    /// The mode-dependent part of the eBPF datapath policy.
    #[cfg(unix)]
    pub fn direct_offload_mode_bits(&self) -> u32 {
        if self.is_global() {
            let direct = match &self.selection {
                Selection::Name(name) => name == "direct",
                #[cfg(feature = "native-api")]
                Selection::Target(target) => {
                    matches!(target, Some(ModeTarget::Node { id, .. }) if *id == honk_config::config::DIRECT_NODE_ID)
                }
            };
            return if direct {
                honk_ebpf_common::DATAPATH_FLAG_OFFLOAD_ALL
            } else {
                0
            };
        }
        if self.is_direct() {
            honk_ebpf_common::DATAPATH_FLAG_OFFLOAD_ALL
        } else if self.is_rule_like() {
            honk_ebpf_common::DATAPATH_FLAG_OFFLOAD_RULE_DIRECT
        } else {
            0
        }
    }

    /// Legacy name-based override, preserving final `must` and `block` decisions.
    /// An unresolved legacy Global selection retains the ordinary route.
    /// Native Global is deliberately blocked here: its caller must use the typed
    /// identity returned by `native_override`, not collapse it into a display name.
    pub fn override_outbound(
        &self,
        outbound_name: &str,
        must: bool,
        selection_resolvable: bool,
    ) -> String {
        if must || outbound_name == "block" {
            return outbound_name.to_string();
        }
        if self.is_direct() {
            return "direct".to_string();
        }
        if self.is_global() {
            match &self.selection {
                Selection::Name(name) if !name.is_empty() && selection_resolvable => {
                    return name.clone();
                }
                Selection::Name(_) => {}
                // Native callers must carry the identity, not downgrade to a display name.
                #[cfg(feature = "native-api")]
                Selection::Target(_) => return "block".to_owned(),
            }
        }
        outbound_name.to_string()
    }
}

/// Apply a request under the command owner's reload lock and config read barrier.
#[cfg(all(unix, feature = "native-api"))]
pub(crate) async fn apply_mode_request(
    config: &honk_config::Config,
    groups: &std::collections::HashMap<String, String>,
    flags: &DatapathFlagsHandle,
    request: crate::control::client::ModeRequest,
) -> Result<ModeState, crate::control::client::ControlError> {
    use crate::control::client::{ControlError, ModeRequest};

    match request {
        ModeRequest::ClashMode(mode) => {
            if flags.snapshot().resolve(&mode).is_none() {
                return Err(ControlError::Unsupported);
            }
            flags.set_clash_mode(&mode, config, groups).await
        }
        #[cfg(feature = "clash-api")]
        ModeRequest::ClashSelection(selection) => {
            if flags.snapshot().is_native()
                && ModeTarget::from_name(&selection, config, groups).is_none()
            {
                return Err(ControlError::Unsupported);
            }
            flags
                .set_clash_global_selection(selection, config, groups)
                .await
        }
    }
    .map_err(|error| {
        tracing::warn!(%error, "mode publication failed");
        ControlError::Unavailable
    })
}

#[cfg(all(unix, test, feature = "native-api"))]
mod request_tests;

#[cfg(unix)]
#[derive(Clone)]
pub struct DatapathFlagsHandle {
    inner: Arc<tokio::sync::Mutex<DatapathFlagsInner>>,
    mode_state: SharedModeState,
}

#[cfg(unix)]
#[derive(Clone)]
struct DatapathFlagsState {
    nfqueue_enabled: bool,
    nfqueue_ready: bool,
    trace_enabled: bool,
    vpn_gate: bool,
    vpn_ready: bool,
    initialized: bool,
    quiescence_failed: bool,
}

#[cfg(unix)]
impl DatapathFlagsState {
    fn compose(&self, mode: &ModeState) -> u32 {
        let mut flags = mode.direct_offload_mode_bits()
            | u32::from(mode.mode_id) << honk_ebpf_common::DATAPATH_FLAG_MODE_SHIFT;
        if self.nfqueue_enabled {
            flags |= honk_ebpf_common::DATAPATH_FLAG_NFQ_ENABLED;
            if self.nfqueue_ready {
                flags |= honk_ebpf_common::DATAPATH_FLAG_NFQ_READY;
            }
        }
        if self.trace_enabled {
            flags |= honk_ebpf_common::DATAPATH_FLAG_TRACE_ENABLED;
        }
        if self.vpn_gate {
            flags |= honk_ebpf_common::DATAPATH_FLAG_VPN_GATE;
            if self.vpn_ready {
                flags |= honk_ebpf_common::DATAPATH_FLAG_VPN_READY;
            }
        }
        flags
    }
}

#[cfg(unix)]
enum Persistence {
    None,
    Mode,
    Global,
}

#[cfg(unix)]
struct DatapathFlagsInner {
    backend: SharedEbpfBackend,
    mode_state: SharedModeState,
    cache_db: Option<Arc<crate::state::cache::CacheDb>>,
    state: DatapathFlagsState,
}

#[cfg(unix)]
impl DatapathFlagsHandle {
    pub fn new(
        backend: SharedEbpfBackend,
        mode_state: SharedModeState,
        cache_db: Option<Arc<crate::state::cache::CacheDb>>,
    ) -> Self {
        Self {
            mode_state: Arc::clone(&mode_state),
            inner: Arc::new(tokio::sync::Mutex::new(DatapathFlagsInner {
                backend,
                mode_state,
                cache_db,
                state: DatapathFlagsState {
                    nfqueue_enabled: false,
                    nfqueue_ready: false,
                    trace_enabled: false,
                    vpn_gate: false,
                    vpn_ready: false,
                    initialized: false,
                    quiescence_failed: false,
                },
            })),
        }
    }

    pub fn snapshot(&self) -> ModeState {
        self.mode_state.read().clone()
    }

    /// Clash participates in the same transient identity owner when native is enabled.
    #[cfg(feature = "native-api")]
    pub(crate) async fn set_clash_mode(
        &self,
        mode: &str,
        config: &honk_config::Config,
        groups: &std::collections::HashMap<String, String>,
    ) -> anyhow::Result<ModeState> {
        self.update(false, move |state, current| {
            anyhow::ensure!(state.initialized, "datapath flags are not initialized");
            let mode = current.resolve(mode).context("invalid clash mode")?;
            if let Selection::Target(target) = &mut current.selection {
                if mode.1 == 1 {
                    // Never replace a stale pinned identity by today's same-name object.
                    if target.is_none() {
                        *target = config
                            .groups
                            .iter()
                            .find_map(|group| {
                                groups.get(&group.name).map(|id| ModeTarget::Group {
                                    id: id.clone(),
                                    name: group.name.clone(),
                                })
                            })
                            .or_else(|| {
                                config.nodes.first().map(|node| ModeTarget::Node {
                                    id: node.id,
                                    name: node.name.clone(),
                                })
                            });
                    }
                    anyhow::ensure!(
                        target
                            .as_ref()
                            .is_some_and(|target| target.present(config, groups)),
                        "mode target is unavailable"
                    );
                }
                current.source = ModeSource::Runtime;
            }
            current.set(mode);
            Ok(Persistence::Mode)
        })
        .await
    }

    #[cfg(all(feature = "native-api", any(feature = "clash-api", test)))]
    pub(crate) async fn set_clash_global_selection(
        &self,
        selection: String,
        config: &honk_config::Config,
        groups: &std::collections::HashMap<String, String>,
    ) -> anyhow::Result<ModeState> {
        self.update(false, move |state, current| {
            anyhow::ensure!(state.initialized, "datapath flags are not initialized");
            current.selection = if current.is_native() {
                current.source = ModeSource::Runtime;
                Selection::Target(Some(
                    ModeTarget::from_name(&selection, config, groups)
                        .context("unknown or ambiguous GLOBAL selection")?,
                ))
            } else {
                Selection::Name(selection)
            };
            Ok(Persistence::Global)
        })
        .await
    }

    /// Lock after config, before backend. Drop before calling any other flags method.
    #[cfg(feature = "native-api")]
    pub(crate) async fn publication(&self) -> DatapathFlagsPublication<'_> {
        DatapathFlagsPublication {
            inner: self.inner.lock().await,
        }
    }

    async fn update(
        &self,
        quiesce: bool,
        change: impl FnOnce(&mut DatapathFlagsState, &mut ModeState) -> anyhow::Result<Persistence>,
    ) -> anyhow::Result<ModeState> {
        let mut inner = self.inner.lock().await;
        let mut state = inner.state.clone();
        let mut mode = inner.mode_state.read().clone();
        let persistence = change(&mut state, &mut mode)?;
        let flags = state.compose(&mode);
        let quiescence = {
            let mut backend = inner.backend.write().await;
            backend
                .set_datapath_flags(flags)
                .with_context(|| format!("failed to publish datapath flags {flags:#010x}"))?;
            if quiesce {
                backend
                    .quiesce_udp_staging()
                    .context("failed to quiesce staged UDP decisions")
            } else {
                Ok(())
            }
        };
        if quiesce {
            state.quiescence_failed = quiescence.is_err();
        }
        inner.state = state;
        publish_mode(&inner.mode_state, mode.clone());
        // The flags write already fenced READY even if staged-state cleanup failed.
        quiescence?;
        #[cfg(feature = "native-api")]
        let persist = !mode.is_native();
        #[cfg(not(feature = "native-api"))]
        let persist = true;
        if let Some(db) = &inner.cache_db
            && persist
        {
            match persistence {
                Persistence::None => {}
                Persistence::Mode => db.save_clash_mode(&mode.mode),
                Persistence::Global => db.save_clash_global(mode.global_selection()),
            }
        }
        Ok(mode)
    }

    pub async fn initialize(
        &self,
        nfqueue_enabled: bool,
        nfqueue_ready: bool,
        vpn_gate: bool,
    ) -> anyhow::Result<()> {
        self.update(false, |state, _| {
            anyhow::ensure!(!state.initialized, "datapath flags are already initialized");
            state.nfqueue_enabled = nfqueue_enabled;
            state.nfqueue_ready = nfqueue_enabled && nfqueue_ready;
            state.vpn_gate = vpn_gate;
            state.vpn_ready = false;
            state.initialized = true;
            state.quiescence_failed = false;
            Ok(Persistence::None)
        })
        .await
        .map(|_| ())
    }

    pub async fn set_vpn_ready(&self, ready: bool) -> anyhow::Result<()> {
        self.update(false, |state, _| {
            anyhow::ensure!(state.initialized, "datapath flags are not initialized");
            state.vpn_ready = ready;
            Ok(Persistence::None)
        })
        .await
        .map(|_| ())
    }

    /// Optional observation only: retain the applied state on write failure and
    /// retry on the next maintenance pass without fencing business traffic.
    /// `recording` must be a side-effect-free effective Settings snapshot.
    #[cfg(feature = "native-api")]
    pub(crate) async fn reconcile_kernel_trace(
        &self,
        recording: impl Fn() -> bool,
    ) -> anyhow::Result<()> {
        let mut inner = self.inner.lock().await;
        if !inner.state.initialized || inner.state.trace_enabled == recording() {
            return Ok(());
        }
        let backend = Arc::clone(&inner.backend);
        let mut backend = backend.write().await;
        // Demand may have changed while waiting for either publication lock.
        // The callback takes only a synchronous Settings snapshot, never a guard
        // across await; terminal disable cannot be undone by this publisher.
        let enabled = recording();
        if inner.state.trace_enabled == enabled {
            return Ok(());
        }
        let mut next = inner.state.clone();
        next.trace_enabled = enabled;
        let flags = next.compose(&inner.mode_state.read());
        backend
            .set_datapath_flags(flags)
            .context("failed to publish kernel trace admission")?;
        inner.state = next;
        Ok(())
    }

    pub async fn set_mode(&self, mode: &str) -> anyhow::Result<()> {
        self.update(false, move |state, current| {
            anyhow::ensure!(state.initialized, "datapath flags are not initialized");
            #[cfg(feature = "native-api")]
            anyhow::ensure!(
                !current.is_native(),
                "native mode requires identity-aware control"
            );
            let mode = current.resolve(mode).context("invalid clash mode")?;
            current.set(mode);
            Ok(Persistence::Mode)
        })
        .await
        .map(|_| ())
    }

    pub async fn set_global_selection(&self, selection: String) -> anyhow::Result<()> {
        self.update(false, move |state, mode| {
            anyhow::ensure!(state.initialized, "datapath flags are not initialized");
            #[cfg(feature = "native-api")]
            anyhow::ensure!(
                !mode.is_native(),
                "native selection requires identity-aware control"
            );
            mode.selection = Selection::Name(selection);
            Ok(Persistence::Global)
        })
        .await
        .map(|_| ())
    }

    pub async fn fence_nfqueue(&self) -> anyhow::Result<()> {
        self.update(true, |state, _| {
            anyhow::ensure!(state.initialized, "datapath flags are not initialized");
            state.nfqueue_ready = false;
            Ok(Persistence::None)
        })
        .await
        .map(|_| ())
    }

    pub async fn reopen_nfqueue(&self) -> anyhow::Result<()> {
        self.update(false, |state, _| {
            anyhow::ensure!(state.initialized, "datapath flags are not initialized");
            anyhow::ensure!(
                !state.quiescence_failed,
                "NFQUEUE requires a complete fence before reopening"
            );
            state.nfqueue_ready = state.nfqueue_enabled;
            Ok(Persistence::None)
        })
        .await
        .map(|_| ())
    }

    pub async fn disable(&self) -> anyhow::Result<()> {
        self.update(false, |state, _| {
            anyhow::ensure!(state.initialized, "datapath flags are not initialized");
            state.nfqueue_enabled = false;
            state.nfqueue_ready = false;
            state.trace_enabled = false;
            state.vpn_gate = false;
            state.vpn_ready = false;
            state.initialized = false;
            Ok(Persistence::None)
        })
        .await
        .map(|_| ())
    }
}

#[cfg(all(unix, feature = "native-api"))]
pub(crate) struct DatapathFlagsPublication<'a> {
    inner: tokio::sync::MutexGuard<'a, DatapathFlagsInner>,
}

#[cfg(all(unix, feature = "native-api"))]
impl DatapathFlagsPublication<'_> {
    /// No await or flags/backend acquisition; uses the already-owned publication backend.
    /// Failure leaves the previous mode/source intact. After routing-root commit the
    /// caller must commit degraded and keep admission closed, not report rejection.
    pub(crate) fn reset_for_activation(
        &mut self,
        backend: &mut dyn crate::ebpf::EbpfBackend,
    ) -> anyhow::Result<()> {
        let modes = {
            let current = self.inner.mode_state.read();
            if !current.is_native() {
                return Ok(());
            }
            Arc::clone(&current.modes)
        };
        anyhow::ensure!(
            self.inner.state.initialized,
            "datapath flags are not initialized"
        );
        let mode = ModeState::native(modes);
        backend
            .set_datapath_flags(self.inner.state.compose(&mode))
            .context("failed to reset runtime mode")?;
        publish_mode(&self.inner.mode_state, mode);
        Ok(())
    }
}

#[cfg(all(unix, test))]
mod tests {
    use super::*;

    #[test]
    fn test_vpn_bypass_datapath_flags_composition() {
        use honk_ebpf_common::{
            DATAPATH_FLAG_NFQ_ENABLED, DATAPATH_FLAG_NFQ_READY, DATAPATH_FLAG_OFFLOAD_RULE_DIRECT,
            DATAPATH_FLAG_TRACE_ENABLED, DATAPATH_FLAG_VPN_GATE, DATAPATH_FLAG_VPN_READY,
        };

        let mode = ModeState::new("rule", "proxy");

        // Gate off, ready off
        let mut state = DatapathFlagsState {
            nfqueue_enabled: true,
            nfqueue_ready: true,
            trace_enabled: true,
            vpn_gate: false,
            vpn_ready: false,
            initialized: true,
            quiescence_failed: false,
        };
        let flags = state.compose(&mode);
        assert_eq!(
            flags,
            DATAPATH_FLAG_OFFLOAD_RULE_DIRECT
                | DATAPATH_FLAG_NFQ_ENABLED
                | DATAPATH_FLAG_NFQ_READY
                | DATAPATH_FLAG_TRACE_ENABLED
        );

        // Gate on, ready off
        state.vpn_gate = true;
        state.vpn_ready = false;
        let flags = state.compose(&mode);
        assert_eq!(
            flags,
            DATAPATH_FLAG_OFFLOAD_RULE_DIRECT
                | DATAPATH_FLAG_NFQ_ENABLED
                | DATAPATH_FLAG_NFQ_READY
                | DATAPATH_FLAG_TRACE_ENABLED
                | DATAPATH_FLAG_VPN_GATE
        );

        // Gate on, ready on
        state.vpn_ready = true;
        let flags = state.compose(&mode);
        assert_eq!(
            flags,
            DATAPATH_FLAG_OFFLOAD_RULE_DIRECT
                | DATAPATH_FLAG_NFQ_ENABLED
                | DATAPATH_FLAG_NFQ_READY
                | DATAPATH_FLAG_TRACE_ENABLED
                | DATAPATH_FLAG_VPN_GATE
                | DATAPATH_FLAG_VPN_READY
        );

        // Clearing ready preserves gate and all other bits
        state.vpn_ready = false;
        let flags = state.compose(&mode);
        assert_eq!(
            flags,
            DATAPATH_FLAG_OFFLOAD_RULE_DIRECT
                | DATAPATH_FLAG_NFQ_ENABLED
                | DATAPATH_FLAG_NFQ_READY
                | DATAPATH_FLAG_TRACE_ENABLED
                | DATAPATH_FLAG_VPN_GATE
        );
    }

    #[test]
    fn test_direct_offload_mode_bits() {
        use honk_ebpf_common::{
            DATAPATH_FLAG_OFFLOAD_ALL as ALL, DATAPATH_FLAG_OFFLOAD_RULE_DIRECT as RULE,
        };
        assert_eq!(
            ModeState::new("rule", "proxy").direct_offload_mode_bits(),
            RULE
        );
        assert_eq!(
            ModeState::new("direct", "proxy").direct_offload_mode_bits(),
            ALL
        );
        assert_eq!(
            ModeState::new("global", "direct").direct_offload_mode_bits(),
            ALL
        );
        assert_eq!(
            ModeState::new("global", "Direct").direct_offload_mode_bits(),
            0
        );
        assert_eq!(
            ModeState::new("global", "proxy").direct_offload_mode_bits(),
            0
        );
    }

    #[test]
    fn test_normalize() {
        let state = ModeState::new("rule", "proxy");
        assert_eq!(state.resolve("rule"), Some(("Rule".into(), 0)));
        assert_eq!(state.resolve("GLOBAL"), Some(("Global".into(), 1)));
        assert_eq!(state.resolve("Direct"), Some(("Direct".into(), 2)));
        assert_eq!(state.resolve("bogus"), None);
    }

    fn custom(mode: &str) -> ModeState {
        let modes = ["Rule", "Global", "Direct", "Google VPN", "AllowAds"].map(str::to_owned);
        ModeState::with_modes(modes.into(), mode, "proxy")
    }

    #[test]
    fn custom_modes_resolve_to_declared_spelling_and_id() {
        let state = custom("google vpn");
        assert_eq!((state.mode.as_str(), state.mode_id), ("Google VPN", 3));
        assert!(state.is_rule_like() && !state.is_rule());
        assert_eq!(state.resolve("ALLOWADS"), Some(("AllowAds".into(), 4)));
        // An unknown startup mode falls back to Rule.
        assert_eq!(
            (custom("Work").mode.as_str(), custom("Work").mode_id),
            ("Rule", 0)
        );
    }

    #[test]
    fn custom_modes_offload_like_rule_and_never_override() {
        use honk_ebpf_common::{
            DATAPATH_FLAG_MODE_SHIFT, DATAPATH_FLAG_OFFLOAD_RULE_DIRECT as RULE,
        };
        let state = custom("AllowAds");
        assert_eq!(state.direct_offload_mode_bits(), RULE);
        assert_eq!(state.override_outbound("proxy", false, true), "proxy");
        let flags = DatapathFlagsState {
            nfqueue_enabled: false,
            nfqueue_ready: false,
            trace_enabled: false,
            vpn_gate: false,
            vpn_ready: false,
            initialized: true,
            quiescence_failed: false,
        };
        assert_eq!(flags.compose(&state), RULE | 4 << DATAPATH_FLAG_MODE_SHIFT);
        assert_eq!(
            flags.compose(&custom("Direct")),
            honk_ebpf_common::DATAPATH_FLAG_OFFLOAD_ALL | 2 << DATAPATH_FLAG_MODE_SHIFT
        );
    }

    #[test]
    fn test_new_fallback() {
        let s = ModeState::new("bogus", "proxy");
        assert_eq!(s.mode, "Rule");
        assert_eq!(s.global_selection(), "proxy");
        assert!(!s.is_direct());
        assert!(!s.is_global());
    }

    #[test]
    fn test_override_outbound_rule_mode_keeps_routing() {
        let s = ModeState::new("rule", "proxy");
        assert_eq!(s.override_outbound("proxy", false, true), "proxy");
        assert_eq!(s.override_outbound("direct", false, true), "direct");
    }

    #[test]
    fn test_override_outbound_direct_and_global() {
        let direct = ModeState::new("direct", "proxy");
        assert_eq!(direct.override_outbound("proxy", false, true), "direct");

        let global = ModeState::new("global", "proxy");
        assert_eq!(global.override_outbound("other", false, true), "proxy");
        // Unresolvable GLOBAL selection keeps the routed outbound.
        assert_eq!(global.override_outbound("other", false, false), "other");
        // Empty selection behaves the same way.
        let empty = ModeState::new("global", "");
        assert_eq!(empty.override_outbound("other", false, true), "other");
    }

    #[test]
    fn test_override_outbound_block_never_overridden() {
        let direct = ModeState::new("direct", "proxy");
        let global = ModeState::new("global", "proxy");
        assert_eq!(direct.override_outbound("block", false, true), "block");
        assert_eq!(global.override_outbound("block", false, true), "block");
    }

    /// dae must-rule semantics: a `(must)` routing result is final and
    /// must survive Direct/Global mode switches, exactly like `block`.
    #[test]
    fn test_override_outbound_must_never_overridden() {
        let rule = ModeState::new("rule", "proxy");
        let direct = ModeState::new("direct", "proxy");
        let global = ModeState::new("global", "proxy");
        for state in [&rule, &direct, &global] {
            assert_eq!(state.override_outbound("proxy", true, true), "proxy");
            assert_eq!(state.override_outbound("direct", true, true), "direct");
            assert_eq!(state.override_outbound("block", true, true), "block");
        }
    }

    type FlagsFixture = (
        DatapathFlagsHandle,
        SharedModeState,
        Arc<parking_lot::Mutex<Vec<u32>>>,
        SharedEbpfBackend,
    );

    fn flags_fixture() -> FlagsFixture {
        let backend = crate::ebpf::mock::MockEbpfBackend::new();
        let writes = backend.datapath_flags_writes.clone();
        let backend: SharedEbpfBackend = Arc::new(tokio::sync::RwLock::new(Box::new(backend)));
        let state = Arc::new(parking_lot::RwLock::new(ModeState::new("Rule", "Proxy")));
        let handle = DatapathFlagsHandle::new(Arc::clone(&backend), Arc::clone(&state), None);
        (handle, state, writes, backend)
    }

    #[tokio::test]
    async fn flags_fence_wins_racing_mode_and_global_updates() {
        use honk_ebpf_common::{
            DATAPATH_FLAG_NFQ_ENABLED as ENABLED, DATAPATH_FLAG_NFQ_READY as READY,
            DATAPATH_FLAG_OFFLOAD_ALL as ALL,
        };

        let (handle, state, writes, _) = flags_fixture();
        handle.initialize(true, true, false).await.unwrap();
        handle.fence_nfqueue().await.unwrap();
        let fenced_at = writes.lock().len();
        let (mode_result, selection_result) = tokio::join!(
            handle.set_mode("Global"),
            handle.set_global_selection("direct".to_string()),
        );
        mode_result.unwrap();
        selection_result.unwrap();
        assert_eq!(state.read().mode, "Global");
        assert_eq!(state.read().global_selection(), "direct");
        assert!(
            writes.lock()[fenced_at..]
                .iter()
                .all(|flags| flags & READY == 0)
        );
        handle.reopen_nfqueue().await.unwrap();
        assert_eq!(
            writes.lock().last().copied(),
            Some(ALL | 1 << honk_ebpf_common::DATAPATH_FLAG_MODE_SHIFT | ENABLED | READY)
        );
    }

    #[tokio::test]
    async fn flags_fence_quiesces_undelivered_staged_state() {
        use honk_ebpf_common::conn::{ConnState, UdpDecisionState};

        let key = honk_ebpf_common::redirect_need::TuplesKey::default();
        let mut mock = crate::ebpf::mock::MockEbpfBackend::new();
        mock.seed_staged_udp_flow(
            &key,
            ConnState {
                state: UdpDecisionState::Pending as u8,
                decision_token: 41,
                ..ConnState::default()
            },
        );
        let backend: SharedEbpfBackend = Arc::new(tokio::sync::RwLock::new(Box::new(mock)));
        let state = Arc::new(parking_lot::RwLock::new(ModeState::new("Rule", "Proxy")));
        let handle = DatapathFlagsHandle::new(Arc::clone(&backend), state, None);

        handle.initialize(true, true, false).await.unwrap();
        handle.fence_nfqueue().await.unwrap();
        assert!(
            backend
                .read()
                .await
                .conn_state_lookup(&key)
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn cancelled_update_leaves_public_and_kernel_state_unchanged() {
        use honk_ebpf_common::{
            DATAPATH_FLAG_NFQ_ENABLED as ENABLED, DATAPATH_FLAG_NFQ_READY as READY,
            DATAPATH_FLAG_OFFLOAD_ALL as ALL, DATAPATH_FLAG_OFFLOAD_RULE_DIRECT as RULE,
        };

        let (handle, state, writes, backend) = flags_fixture();
        handle.initialize(true, true, false).await.unwrap();
        let backend_guard = backend.write().await;
        let pending = {
            let handle = handle.clone();
            tokio::spawn(async move { handle.set_mode("Direct").await })
        };
        tokio::task::yield_now().await;
        pending.abort();
        assert!(pending.await.unwrap_err().is_cancelled());
        drop(backend_guard);

        assert_eq!(state.read().mode, "Rule");
        assert_eq!(writes.lock().as_slice(), [RULE | ENABLED | READY]);
        handle.set_mode("Direct").await.unwrap();
        assert_eq!(state.read().mode, "Direct");
        assert_eq!(
            writes.lock().as_slice(),
            [
                RULE | ENABLED | READY,
                ALL | 2 << honk_ebpf_common::DATAPATH_FLAG_MODE_SHIFT | ENABLED | READY
            ]
        );
    }

    #[cfg(feature = "native-api")]
    #[tokio::test]
    async fn trace_publication_retries_failure_without_changing_mode_or_nfqueue() {
        use honk_ebpf_common::{
            DATAPATH_FLAG_MODE_SHIFT, DATAPATH_FLAG_NFQ_ENABLED as ENABLED,
            DATAPATH_FLAG_NFQ_READY as READY, DATAPATH_FLAG_OFFLOAD_ALL as ALL,
            DATAPATH_FLAG_TRACE_ENABLED as TRACE,
        };
        const DIRECT: u32 = ALL | 2 << DATAPATH_FLAG_MODE_SHIFT;
        const GLOBAL: u32 = ALL | 1 << DATAPATH_FLAG_MODE_SHIFT;
        let (handle, _, writes, backend) = flags_fixture();
        handle.initialize(true, true, false).await.unwrap();
        for (previous, desired) in [(false, true), (true, false)] {
            backend
                .write()
                .await
                .arm_datapath_flags_write_fault(1)
                .unwrap();
            assert!(handle.reconcile_kernel_trace(|| desired).await.is_err());
            assert_eq!(handle.inner.lock().await.state.trace_enabled, previous);
            handle.set_mode("Direct").await.unwrap();
            assert_eq!(
                writes.lock().last().copied(),
                Some(DIRECT | ENABLED | READY | if previous { TRACE } else { 0 })
            );
            handle.reconcile_kernel_trace(|| desired).await.unwrap();
            assert_eq!(
                writes.lock().last().copied(),
                Some(DIRECT | ENABLED | READY | if desired { TRACE } else { 0 })
            );
            let count = writes.lock().len();
            handle.reconcile_kernel_trace(|| desired).await.unwrap();
            assert_eq!(
                writes.lock().len(),
                count,
                "unchanged demand must not write"
            );
        }
        handle.reconcile_kernel_trace(|| true).await.unwrap();
        let (fenced, mode) = tokio::join!(handle.fence_nfqueue(), handle.set_mode("Global"));
        fenced.unwrap();
        mode.unwrap();
        handle.set_global_selection("direct".into()).await.unwrap();
        assert_eq!(
            writes.lock().last().copied(),
            Some(GLOBAL | ENABLED | TRACE)
        );
        handle.reopen_nfqueue().await.unwrap();
        assert_eq!(
            writes.lock().last().copied(),
            Some(GLOBAL | ENABLED | READY | TRACE)
        );
        handle.disable().await.unwrap();
        assert_eq!(writes.lock().last().copied(), Some(GLOBAL));
        let count = writes.lock().len();
        handle.reconcile_kernel_trace(|| true).await.unwrap();
        assert_eq!(
            writes.lock().len(),
            count,
            "terminal disable cannot be reopened"
        );
    }

    #[cfg(feature = "native-api")]
    #[tokio::test]
    async fn trace_publication_rechecks_demand_after_backend_wait() {
        use honk_ebpf_common::DATAPATH_FLAG_TRACE_ENABLED as TRACE;
        use std::sync::atomic::{AtomicBool, Ordering};
        let (handle, _, writes, backend) = flags_fixture();
        handle.initialize(true, true, false).await.unwrap();
        let recording = AtomicBool::new(true);
        let held = backend.write().await;
        let pending = handle.reconcile_kernel_trace(|| recording.load(Ordering::Acquire));
        tokio::pin!(pending);
        assert!(futures::poll!(pending.as_mut()).is_pending());
        recording.store(false, Ordering::Release);
        drop(held);
        pending.await.unwrap();
        assert_eq!(
            writes.lock().len(),
            1,
            "a withdrawn enable must not publish"
        );
        handle.reconcile_kernel_trace(|| true).await.unwrap();
        assert_ne!(writes.lock().last().unwrap() & TRACE, 0);
        let held = backend.write().await;
        let pending = handle.reconcile_kernel_trace(|| recording.load(Ordering::Acquire));
        tokio::pin!(pending);
        assert!(futures::poll!(pending.as_mut()).is_pending());
        recording.store(true, Ordering::Release);
        drop(held);
        pending.await.unwrap();
        assert_eq!(
            writes.lock().len(),
            2,
            "a withdrawn disable must not publish"
        );
        recording.store(false, Ordering::Release);
        let held = backend.write().await;
        let pending = handle.reconcile_kernel_trace(|| recording.load(Ordering::Acquire));
        tokio::pin!(pending);
        assert!(futures::poll!(pending.as_mut()).is_pending());
        let disabled = handle.disable();
        tokio::pin!(disabled);
        assert!(futures::poll!(disabled.as_mut()).is_pending());
        drop(held);
        pending.await.unwrap();
        disabled.await.unwrap();
        assert_eq!(writes.lock().last().unwrap() & TRACE, 0);
        let count = writes.lock().len();
        handle.reconcile_kernel_trace(|| true).await.unwrap();
        assert_eq!(writes.lock().len(), count);
    }
}
