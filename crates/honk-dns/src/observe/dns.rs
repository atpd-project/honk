//! Where DNS evidence lands: flow steps and the client query log.

use std::{
    net::SocketAddr,
    sync::{Arc, Weak},
    time::Duration,
};

use super::flows::{FlowStore, record::StepData};
use crate::{outcome::DnsOutcome, query::IngressProfile};

pub mod history;

use history::DnsHistory;

pub struct DnsRecorder {
    flows: Weak<FlowStore>,
    history: DnsHistory,
}

impl DnsRecorder {
    pub fn new(instance: String, flows: Weak<FlowStore>, recording: bool) -> Self {
        Self {
            flows,
            history: DnsHistory::new(instance, recording),
        }
    }

    pub fn instance(&self) -> &str {
        self.history.instance()
    }

    pub fn history(&self) -> &DnsHistory {
        &self.history
    }

    pub fn record_flow(
        &self,
        context: honk_outbound::runtime::flow_observation::FlowContext,
        data: StepData,
    ) -> bool {
        self.flows.upgrade().is_some_and(|flows| {
            let mut text = uuid::Uuid::encode_buffer();
            flows.record_step(
                context.flow_id.hyphenated().encode_lower(&mut text),
                Some(context.generation),
                data,
            )
        })
    }

    pub fn recording(&self) -> bool {
        self.history.recording()
    }
}

/// The recorder a DNS service reports to, attached after the service is built.
#[derive(Clone, Default)]
pub struct DnsObserver(Arc<parking_lot::RwLock<Weak<DnsRecorder>>>);

impl DnsObserver {
    pub fn attach(&self, recorder: Weak<DnsRecorder>) {
        *self.0.write() = recorder;
    }

    pub fn recording(&self) -> bool {
        self.0
            .read()
            .upgrade()
            .is_some_and(|recorder| recorder.recording())
    }

    pub fn observe_client(
        &self,
        query: &[u8],
        ingress: IngressProfile,
        source: Option<SocketAddr>,
        outcome: Option<&DnsOutcome>,
        response: &[u8],
        elapsed: Duration,
    ) {
        let recorder = self.0.read().upgrade();
        if let Some(recorder) = recorder {
            recorder
                .history
                .capture(query, ingress, source, outcome, response, elapsed);
        }
    }

    /// Captures the recorder for one operation, only inside an observed flow.
    pub fn operation(&self) -> DnsOperation {
        DnsOperation(
            if honk_outbound::runtime::flow_observation::current().is_some() {
                self.0.read().clone()
            } else {
                Weak::new()
            },
        )
    }
}

pub struct DnsOperation(Weak<DnsRecorder>);

impl DnsOperation {
    pub fn scope<F: Future>(&self, operation: F) -> impl Future<Output = F::Output> {
        super::flows::dns::scope_api(Weak::clone(&self.0), operation)
    }
}
