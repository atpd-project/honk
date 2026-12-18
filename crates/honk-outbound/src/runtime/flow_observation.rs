//! Source-owned, optional evidence for one observed business operation.

pub use honk_transport::flow_observation::*;

#[cfg(feature = "flow-observation")]
pub(crate) async fn observe_chain_request<
    F: std::future::Future<Output = anyhow::Result<crate::proxy::ProxyStream>>,
>(
    dial: F,
) -> anyhow::Result<crate::proxy::ProxyStream> {
    honk_transport::flow_observation::observe_chain_request_with(
        dial,
        |stream, attempt| stream.with_owner(attempt),
        |error| {
            crate::proxy::packet_rejection(error) == Some(crate::proxy::PacketRejection::Cancelled)
        },
    )
    .await
}

#[cfg(not(feature = "flow-observation"))]
#[inline]
pub(crate) fn observe_chain_request<F: std::future::Future>(future: F) -> F {
    future
}

#[cfg(all(test, feature = "flow-observation"))]
mod tests;
