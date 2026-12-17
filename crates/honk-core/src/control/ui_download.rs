//! Lifecycle handle for the optional startup external-UI download task.
//!
//! Kept in `honk-core::control` so the control plane can cleanly drain and join
//! an in-flight download during shutdown without depending on `clash_api`.

use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Owns the one startup download; stopping never schedules a retry.
#[must_use = "retain the UI download owner and call stop_and_join before teardown"]
pub struct UiDownloadTask {
    stop: watch::Sender<bool>,
    handle: Option<JoinHandle<()>>,
}

impl UiDownloadTask {
    pub fn new(stop: watch::Sender<bool>, handle: JoinHandle<()>) -> Self {
        Self {
            stop,
            handle: Some(handle),
        }
    }

    pub async fn stop_and_join(&mut self) -> anyhow::Result<()> {
        self.stop.send_replace(true);
        if let Some(handle) = self.handle.as_mut() {
            // Await in place: a caller's deadline must not lose the extraction join.
            let result = handle.await;
            self.handle = None;
            result.map_err(|error| anyhow::anyhow!("external UI download task failed: {error}"))?;
        }
        Ok(())
    }

    #[cfg(all(test, feature = "clash-api"))]
    pub(crate) fn from_handle(handle: JoinHandle<()>) -> Self {
        Self {
            stop: watch::channel(false).0,
            handle: Some(handle),
        }
    }
}

impl Drop for UiDownloadTask {
    fn drop(&mut self) {
        self.stop.send_replace(true);
        if self.handle.is_some() {
            tracing::error!("external UI download owner dropped without stop_and_join");
        }
    }
}
