//! honk-config: Configuration types and parsing for honk.
//!
//! This crate defines the configuration schema for honk — proxy node
//! definitions, routing rules, DNS settings, and subscription management.
//! Configurations use JSON (canonical `honk` JSON or `sing-box` JSON).

pub mod assets;
pub mod check;
pub mod config;
pub mod cron;
pub mod diagnostic;
pub mod dns;
pub mod endpoint;
pub mod error;
pub mod experimental;
pub mod group;
pub mod group_filter;
pub mod group_graph;
pub mod inbound;
pub mod json_edit;
pub mod node;
pub mod options;
pub mod paths;
pub mod route;
pub mod routing;
pub mod share_link;
pub mod sing_box_json;
pub mod sources;
pub mod subscription;
pub mod tailscale;
pub mod types;

pub use config::Config;
pub use diagnostic::ConfigDiagnostic;
pub use error::{ConfigError, DetailedConfigError, ErrorCategory};
pub use group::{Group, GroupPolicy};
pub use group_filter::{resolve_group_filters, resolve_programmatic_groups};
pub use inbound::{InboundConfig, InboundType, InboundUser};
pub use node::{Node, OutboundConfig};
pub use routing::{RoutingConfig, RoutingRule};
