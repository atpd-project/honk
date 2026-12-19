//! Data-plane DNS and flow observation primitives shared between `honk-dns`,
//! `honk-core`, and `honk-native-api`.

pub mod catalog;
pub mod dns;
pub mod flows;
pub mod rules;
pub mod vocab;

pub use dns::{DnsObserver, DnsOperation, DnsRecorder};

use std::time::SystemTime;

use serde_json::Value;

/// Largest integer a JSON reader can hold exactly (2^53 - 1).
pub const MAX_SAFE_UINT: u64 = 9_007_199_254_740_991;

/// Where recorded evidence announces itself to readers.
pub trait Events: Send + Sync {
    fn publish(&self, kind: &'static str, data: Value, flow_id: Option<&str>);
    fn flow_updated(&self, flow_id: &str, revision: u64);
}

pub fn timestamp(time: SystemTime) -> String {
    jiff::Timestamp::try_from(time)
        .unwrap_or(jiff::Timestamp::UNIX_EPOCH)
        .strftime("%Y-%m-%dT%H:%M:%S%.3fZ")
        .to_string()
}

/// Pins `$future` in place for a scope hook, which borrows it so the hook's
/// own state stays small.
#[macro_export]
macro_rules! scope_pin {
    ($future:ident) => {
        let $future = std::pin::pin!($future);
    };
}
pub use crate::scope_pin;

#[cfg(any(test, feature = "test-support"))]
pub struct TestEvents {
    published: parking_lot::Mutex<Vec<&'static str>>,
}

#[cfg(any(test, feature = "test-support"))]
impl TestEvents {
    pub fn new(_instance_id: String) -> Self {
        Self {
            published: parking_lot::Mutex::new(Vec::new()),
        }
    }

    pub fn buffered_kinds(&self) -> Vec<&'static str> {
        self.published.lock().clone()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Events for TestEvents {
    fn publish(&self, kind: &'static str, _data: Value, _flow_id: Option<&str>) {
        self.published.lock().push(kind);
    }

    fn flow_updated(&self, _flow_id: &str, _revision: u64) {
        self.published.lock().push("flow.updated");
    }
}
