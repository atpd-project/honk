use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use honk_outbound::proxy::PacketTransport;
use honk_outbound::quic::packet_transport_endpoint_with_metrics;
use honk_outbound::runtime::TaskOwner;
use quinn::ClientConfig;

use crate::alive::{HealthCheckError, ProbeCancellation, ProbeMeasurement};

/// Establish a QUIC connection through a proxied UDP tunnel and time the
/// handshake.  This is the real QUIC liveness probe: unlike a bare
/// Version-Negotiation trigger (which many frontends ignore), it proves
/// TLS-in-QUIC reachability through the node's UDP path.  `config` comes from
/// [`honk_outbound::quic::client_config`] — pass a node with `skip_cert_verify`
/// for pure liveness probing.
pub async fn quic_handshake_probe(
    transport: Arc<dyn PacketTransport>,
    target: SocketAddr,
    server_name: &str,
    config: &ClientConfig,
    timeout: Duration,
    cancel: ProbeCancellation,
) -> anyhow::Result<ProbeMeasurement> {
    if cancel.is_cancelled() {
        return Err(HealthCheckError::Stopped.into());
    }
    let tasks = Arc::new(TaskOwner::production());
    let endpoint =
        match packet_transport_endpoint_with_metrics(transport, target, false, Some(&tasks)) {
            Ok(endpoint) => endpoint,
            Err(error) => {
                tasks.close().await;
                if tasks.has_failed() {
                    cancel.report_cleanup_failure();
                }
                return Err(error.into());
            }
        };
    let result = async {
        let start = Instant::now();
        let connecting = endpoint
            .endpoint()
            .connect_with(config.clone(), target, server_name)
            .context("create QUIC connecting")?;
        let conn = cancel
            .run(tokio::time::timeout(timeout, connecting))
            .await
            .ok_or(HealthCheckError::Stopped)?
            .context("QUIC handshake timeout")
            .and_then(|result| result.map_err(anyhow::Error::from))
            .map_err(|error| endpoint.terminal_error().map_or(error, anyhow::Error::from))?;
        let measured = ProbeMeasurement {
            latency: start.elapsed(),
            observed_at: std::time::SystemTime::now(),
        };
        conn.close(quinn::VarInt::from_u32(0), b"probe");
        Ok(measured)
    }
    .await;
    let joined = endpoint.close(Duration::from_secs(2)).await;
    tasks.close().await;
    if !joined || tasks.has_failed() {
        cancel.report_cleanup_failure();
        return result.and_then(|_| Err(HealthCheckError::WorkerFailed.into()));
    }
    result
}

#[cfg(test)]
mod tests;
