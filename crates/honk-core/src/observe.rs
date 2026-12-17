//! Engine-side observation contract: identities and evidence the data path
//! records, independent of the native HTTP surface that serves them.

#[cfg(any(test, feature = "test-support"))]
pub use honk_dns::observe::TestEvents;
pub use honk_dns::observe::{
    DnsObserver, DnsOperation, DnsRecorder, Events, MAX_SAFE_UINT, catalog, dns, rules, scope_pin,
    timestamp, vocab,
};

pub mod flows {
    pub use honk_dns::observe::flows::*;
    pub use honk_ebpf_runtime::kernel;
}

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::SystemTime;

use futures::future::BoxFuture;
use honk_config::Config;
use serde_json::json;

use catalog::{Catalog, CatalogIdentity};
use flows::FlowStore;

/// The observation surface that owns the recorders' runtime settings.
pub trait Owner: Send + Sync {
    /// Applies `config`'s recorder settings after a reload that replaced the accepted sources.
    fn activate(&self, config: &Config);
    /// Pauses background probes; an absent or stopped probe worker is success.
    fn pause_probes(&self) -> BoxFuture<'_, anyhow::Result<()>>;
}

/// What the engine records into and the generation bookkeeping readers see.
pub struct Observation {
    pub instance_id: String,
    pub flows: Arc<FlowStore>,
    pub catalog: Arc<Catalog>,
    pub dns: Arc<DnsRecorder>,
    pub events: Arc<dyn Events>,
    pub sources: Arc<crate::configuration::AcceptedSources>,
    reloading: AtomicBool,
    activated: parking_lot::Mutex<Option<(u64, SystemTime)>>,
}

/// Marks a configuration activation in progress until dropped.
pub struct ReloadGuard<'a>(&'a AtomicBool);

impl Drop for ReloadGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl Observation {
    pub fn new(
        instance_id: String,
        flows: Arc<FlowStore>,
        catalog: Arc<Catalog>,
        dns: Arc<DnsRecorder>,
        events: Arc<dyn Events>,
        sources: Arc<crate::configuration::AcceptedSources>,
    ) -> Self {
        Self {
            instance_id,
            flows,
            catalog,
            dns,
            events,
            sources,
            reloading: AtomicBool::new(false),
            activated: parking_lot::Mutex::new(None),
        }
    }

    pub fn begin_reload(&self) -> ReloadGuard<'_> {
        self.reloading.store(true, Ordering::Release);
        ReloadGuard(&self.reloading)
    }

    pub fn reloading(&self) -> bool {
        self.reloading.load(Ordering::Acquire)
    }

    /// The startup generation has no commit; it becomes active when the engine first runs.
    pub fn started(&self, generation: u64) {
        self.activated
            .lock()
            .get_or_insert((generation, SystemTime::now()));
    }

    pub fn activated_at(&self, generation: u64) -> Option<SystemTime> {
        self.activated
            .lock()
            .filter(|(activated, _)| *activated == generation)
            .map(|(_, at)| at)
    }

    pub fn committed(&self, identity: Arc<CatalogIdentity>, previous: u64, generation: u64) {
        self.catalog.install_prepared(Arc::clone(&identity));
        self.sources
            .generation_committed(&identity.revision, generation);
        if previous != generation {
            *self.activated.lock() = Some((generation, SystemTime::now()));
            self.events.publish(
                "generation.changed",
                json!({
                    "previous_generation_id": format!("{}:{previous}", self.instance_id),
                    "generation_id": format!("{}:{generation}", self.instance_id),
                }),
                None,
            );
        }
        self.events.publish("runtime.updated", json!({}), None);
    }

    #[cfg(test)]
    pub fn for_test(config: &Config) -> Arc<Self> {
        let instance_id = uuid::Uuid::new_v4().to_string();
        let events: Arc<dyn Events> = Arc::new(TestEvents::new(instance_id.clone()));
        let flows = Arc::new(FlowStore::new(instance_id.clone(), Arc::clone(&events)));
        flows.set_recording(
            config.experimental.native_api.enabled && config.experimental.native_api.record_flows,
        );
        let dns = Arc::new(DnsRecorder::new(
            instance_id.clone(),
            Arc::downgrade(&flows),
            config.experimental.native_api.enabled && config.experimental.native_api.record_dns_log,
        ));
        Arc::new(Self::new(
            instance_id,
            flows,
            Arc::new(Catalog::new(config)),
            dns,
            events,
            Arc::default(),
        ))
    }
}

#[cfg(test)]
pub struct TestOwner {
    flows: Arc<FlowStore>,
}

#[cfg(test)]
impl TestOwner {
    pub fn for_observation(obs: &Observation) -> Arc<dyn Owner> {
        Arc::new(Self {
            flows: Arc::clone(&obs.flows),
        })
    }
}

#[cfg(test)]
impl Owner for TestOwner {
    fn activate(&self, config: &Config) {
        self.flows.set_recording(
            config.experimental.native_api.enabled && config.experimental.native_api.record_flows,
        );
    }

    fn pause_probes(&self) -> BoxFuture<'_, anyhow::Result<()>> {
        Box::pin(async { Ok(()) })
    }
}
