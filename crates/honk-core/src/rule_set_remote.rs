//! Remote `sing-box` rule-set fetcher and background updater bridge.
//!
//! The implementation lives in [`honk_provider::rule_set_remote`]; this thin
//! module re-exports the preparation/refresh entry points and adapts the
//! background updater's reload callback to [`crate::control::ControlCommand`].

pub use honk_provider::rule_set_remote::{prepare_remote_rule_sets, refresh_remote_rule_set};

#[cfg(unix)]
use tokio::sync::mpsc;
#[cfg(unix)]
use tracing::info;

#[cfg(unix)]
use crate::control::ControlCommand;
#[cfg(unix)]
use crate::download_route::SharedOutbounds;

/// Spawn the background rule-set updater task backed by `honk_provider`,
/// forwarding updates into the control plane via `ControlCommand::ReloadConfig`.
#[cfg(unix)]
pub(crate) fn spawn_rule_set_updater(
    outbounds: SharedOutbounds,
    cmd_tx: mpsc::Sender<ControlCommand>,
) -> tokio::task::JoinHandle<()> {
    let closed_tx = cmd_tx.clone();
    honk_provider::rule_set_remote::spawn_rule_set_updater(
        outbounds,
        move || closed_tx.is_closed(),
        move |request_id, latest_cfg| {
            let cmd_tx = cmd_tx.clone();
            async move {
                let (tx, rx) = tokio::sync::oneshot::channel();
                let cmd = ControlCommand::ReloadConfig {
                    request_id,
                    config: Box::new(latest_cfg),
                    diagnostics: Vec::new(),
                    #[cfg(feature = "native-api")]
                    sources: None,
                    #[cfg(feature = "native-api")]
                    expected_group_revision: None,
                    result: tx,
                };
                if cmd_tx.send(cmd).await.is_err() {
                    return false;
                }
                match rx.await {
                    Ok(reply) => {
                        info!(outcome = ?reply.outcome, "reloaded runtime after rule-set update");
                        true
                    }
                    Err(_) => false,
                }
            }
        },
    )
}
