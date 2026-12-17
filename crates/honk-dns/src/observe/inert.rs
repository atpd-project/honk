//! Inert twin of the observation contract for builds without `native-api`:
//! uninhabited or zero-sized types keep fields free and every hook folds away,
//! so engine call sites need no feature gates.

#[path = "vocab.rs"]
#[allow(
    dead_code,
    reason = "only the variants engine call sites name are built"
)]
pub mod vocab;

#[derive(Clone, Default)]
pub struct DnsObserver;

impl DnsObserver {
    #[inline]
    pub fn operation(&self) -> DnsOperation {
        DnsOperation
    }
}

pub struct DnsOperation;

impl DnsOperation {
    #[inline]
    pub fn scope<F: Future>(&self, operation: F) -> F {
        operation
    }
}

#[macro_export]
macro_rules! scope_pin {
    ($future:ident) => {};
}
pub use crate::scope_pin;

pub mod flows {
    pub enum FlowGuard {}

    impl FlowGuard {
        #[inline]
        pub fn transition(
            &self,
            _state: crate::observe::vocab::ConnectionState,
            _reason: &'static str,
            _milestone: crate::observe::vocab::ConnectionMilestone,
            _reply_received: Option<bool>,
        ) {
            match *self {}
        }

        #[inline]
        pub fn attach_connection(&self, _connection_id: &str) {
            match *self {}
        }

        #[inline]
        pub fn accepted_send(&self) {
            match *self {}
        }
    }

    pub mod record {
        pub enum OutboundAttempt {}
    }

    pub mod dns {
        use std::net::{IpAddr, SocketAddr};

        use honk_config::node::Node;
        use honk_outbound::{alive::IpVersion, group::observation::SelectionObservation};

        use super::record::OutboundAttempt;
        use crate::{
            forwarder::DnsForwardError,
            outcome::DnsOutcome,
            query::{DnsRequestMeta, IngressProfile},
        };
        use honk_router::{ConnectionInfo, Router};

        #[inline]
        pub fn scope_purpose<F: Future>(_purpose: &'static str, future: F) -> F {
            future
        }

        #[inline]
        pub fn outbound_dial_scope<F: Future>(_node: &Node, _routed: bool, future: F) -> F {
            future
        }

        #[inline]
        pub fn client_scope<F: Future>(
            _raw: &[u8],
            _ingress: IngressProfile,
            _metadata: DnsRequestMeta,
            future: F,
        ) -> F {
            future
        }

        #[inline]
        pub fn exchange_scope<F: Future>(_raw: &[u8], _upstream: &str, future: F) -> F {
            future
        }

        #[inline]
        pub fn transport_exchange_scope<F: Future>(_raw: &[u8], future: F) -> F {
            future
        }

        #[inline]
        pub fn outbound_scope<F: Future>(_attempt: Option<&OutboundAttempt>, future: F) -> F {
            future
        }

        #[inline]
        pub fn source(_source: &'static str, _cache: Option<&'static str>) {}

        #[inline]
        pub fn cache_state(_cache: &'static str) {}

        #[inline]
        pub fn transport(_upstream: &'static str, _carrier: &'static str) {}

        #[inline]
        pub fn tcp_fallback() {}

        #[inline]
        pub fn delivery(_status: &'static str, _error: Option<&'static str>) {}

        #[inline]
        pub fn reply_delivery<T, E, C>(
            _result: &Result<Result<T, E>, C>,
            _complete: impl FnOnce(&T) -> bool,
            _failure: &'static str,
        ) {
        }

        #[inline]
        pub fn decision(_status: &'static str, _error: Option<&'static str>) {}

        #[inline]
        pub fn route_upstream(router: &Router, input: &ConnectionInfo) -> (String, Option<String>) {
            (router.route(input).to_owned(), None)
        }

        #[derive(Default)]
        pub struct SelectionPath;

        #[inline]
        pub fn selection_evaluated(_observation: Option<&SelectionObservation>) -> SelectionPath {
            SelectionPath
        }

        #[inline]
        pub fn selection_path(
            _selections: &SelectionPath,
            _chain: &[String],
            _dialed: &honk_outbound::group::OwnedTarget,
            _family: IpVersion,
        ) -> SelectionPath {
            SelectionPath
        }

        #[inline]
        pub fn outbound_evidence(
            _outbound: &str,
            _routing_source: crate::observe::vocab::RoutingSource,
            _evaluation_id: Option<String>,
            _dialed: Option<&honk_outbound::group::OwnedTarget>,
            _target: SocketAddr,
            _selection_path: SelectionPath,
        ) -> Option<OutboundAttempt> {
            None
        }

        pub enum LookupGuard {}

        impl LookupGuard {
            #[inline]
            pub fn start(
                _raw: &[u8],
                _ingress: IngressProfile,
                _metadata: DnsRequestMeta,
            ) -> Option<Self> {
                None
            }

            #[inline]
            pub fn scope<F: Future>(&self, _future: F) -> F {
                match *self {}
            }

            #[inline]
            pub fn outcome(&mut self, _result: &Result<DnsOutcome, DnsForwardError>) {
                match *self {}
            }
        }

        pub enum RuleCapture {}

        impl RuleCapture {
            #[inline]
            pub fn request(
                _name: &str,
                _query_type: u16,
                _source_ip: Option<IpAddr>,
            ) -> Option<Self> {
                None
            }

            #[inline]
            pub fn response(
                _name: &str,
                _query_type: u16,
                _ips: &[IpAddr],
                _from: &str,
            ) -> Option<Self> {
                None
            }

            #[inline]
            pub fn begin_rule(
                &mut self,
                _index: Option<usize>,
                _conditions: &[honk_config::dns::DnsCond],
            ) {
                match *self {}
            }

            #[inline]
            pub fn condition(&mut self, _index: usize, _matched: bool) {
                match *self {}
            }

            #[inline]
            pub fn rule_result(&mut self, _matched: bool) {
                match *self {}
            }

            #[inline]
            pub fn finish(self, _action: &'static str, _outbound: Option<&str>) {
                match self {}
            }
        }
    }
}
