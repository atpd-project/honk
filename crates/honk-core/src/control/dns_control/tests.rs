use super::*;
use crate::routing::Router;
use honk_dns::forwarder::{DnsForwarder, DnsUpstreamPool};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::Notify;

mod fixtures;
#[cfg(feature = "tailscale")]
mod magic_dns;
mod singleflight;
mod snapshots;
mod tcp;
mod udp;

use fixtures::*;
