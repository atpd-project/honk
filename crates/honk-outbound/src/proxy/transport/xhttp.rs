//! Thin `NodeRuntime`-binding re-exports over [`honk_transport::v2ray_transport::xhttp`].

use std::sync::Arc;
use std::time::Duration;

pub(crate) use honk_transport::v2ray_transport::xhttp::XhttpRuntime;
#[cfg(test)]
pub(crate) use honk_transport::v2ray_transport::xhttp::{
    XhttpHost, XhttpPreparation, XhttpSession, browser, preparation, request, response, session,
    stream, upload,
};

use crate::runtime::NodeRuntime;

pub(crate) async fn warm(runtime: &Arc<NodeRuntime>, timeout: Duration) -> anyhow::Result<()> {
    let transport = runtime
        .xhttp
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("no XHTTP runtime"))?;
    transport.warm(runtime, timeout).await
}

#[cfg(test)]
mod tests;
