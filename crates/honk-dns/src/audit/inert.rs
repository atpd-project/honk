//! Zero-sized audit hooks for builds without `dns-syslog`.

use std::net::SocketAddr;

use crate::{outcome::DnsOutcome, query::IngressProfile};

#[derive(Clone, Copy, Default)]
pub struct DnsAudit;

pub enum DnsAuditQuery {}
pub enum DnsAuditWorker {}

pub fn validate_config(log: &honk_config::config::LogConfig) -> anyhow::Result<()> {
    anyhow::ensure!(
        !log.syslog_dns_enabled,
        "DNS syslog requires the dns-syslog Cargo feature"
    );
    Ok(())
}

impl DnsAudit {
    #[inline]
    pub fn begin_udp(&self, _query: &[u8], _source: SocketAddr) -> Option<DnsAuditQuery> {
        None
    }

    #[inline]
    pub fn begin(
        &self,
        _query: &[u8],
        _ingress: IngressProfile,
        _source: SocketAddr,
    ) -> Option<DnsAuditQuery> {
        None
    }
}

impl DnsAuditQuery {
    #[inline]
    pub fn discard(self) {
        match self {}
    }

    #[inline]
    pub fn finish(self, _response: &[u8], _outcome: Option<&DnsOutcome>) {
        match self {}
    }
}

impl DnsAuditWorker {
    pub fn start(config: &honk_config::Config) -> anyhow::Result<(DnsAudit, Option<Self>)> {
        validate_config(&config.log)?;
        Ok((DnsAudit, None))
    }

    #[inline]
    pub async fn shutdown(&mut self) {
        match *self {}
    }
}
