use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use anyhow::{Context as _, anyhow};
use quinn::{Connection, RecvStream, SendStream, VarInt};
use tracing::debug;

use crate::proxy::quic_carrier_error;

use super::{QuicBiStream, QuicClient, now_secs};

// ---------------------------------------------------------------------------
// Shared skeletons for the TUIC / Hysteria2 protocol handlers
// ---------------------------------------------------------------------------

/// Per-connection state shared by the QUIC proxy handlers: the activity
/// bookkeeping used by the dial retry skeleton and the idle reaper.
pub(crate) trait QuicConnState: Send + Sync + 'static {
    /// Record activity on the connection (resets the idle reaper).
    fn touch(&self);
    /// Counter of open streams/bridges on this connection.
    fn open_counter(&self) -> &Arc<AtomicUsize>;
    /// Include watchdog retirements from this connection in aggregate telemetry.
    fn enable_telemetry(&self);
}

/// TUIC-style exporter authentication (sing `clientHandshake`,
/// `client.go:197-214`): one uni stream carrying
/// `[version, 0x00, uuid(16), token(32)]` where
/// `token = TLS ExportKeyingMaterial(label = uuid, context = password, 32)`.
///
/// There is no positive auth acknowledgement: a server that rejects the
/// credentials closes the connection, so the call waits a brief `grace`
/// period for that to surface as a dial error here instead of a stream
/// failure on the first proxied connection. Returns the auth stream.
pub(crate) async fn exporter_auth(
    conn: &Connection,
    uuid: &[u8; 16],
    password: &str,
    version: u8,
    finish: bool,
    grace: Duration,
) -> anyhow::Result<SendStream> {
    let mut token = [0u8; 32];
    conn.export_keying_material(&mut token, uuid, password.as_bytes())
        .map_err(|e| anyhow!("QUIC exporter auth: TLS keying material export failed: {e:?}"))?;
    let mut auth = Vec::with_capacity(2 + 16 + 32);
    auth.push(version);
    auth.push(0x00); // CMD_AUTHENTICATE
    auth.extend_from_slice(uuid);
    auth.extend_from_slice(&token);
    let mut stream = conn
        .open_uni()
        .await
        .context("QUIC exporter auth: open authenticate stream")?;
    stream
        .write_all(&auth)
        .await
        .context("QUIC exporter auth: send authenticate")?;
    if finish {
        stream
            .finish()
            .context("QUIC exporter auth: finish authenticate stream")?;
    }
    tokio::select! {
        e = conn.closed() => Err(anyhow::Error::new(e).context("QUIC exporter auth: connection closed during authentication")),
        _ = tokio::time::sleep(grace) => Ok(stream),
    }
}

/// Per-tick callback for [`spawn_conn_reaper`] (TUIC's heartbeat datagram);
/// returning false ends the reaper loop.
type ReaperTick = Box<dyn Fn(&Connection) -> bool + Send + 'static>;

/// Spawn the idle-connection reaper shared by the QUIC protocol handlers:
/// every `interval`, close the connection when the owning protocol state was
/// dropped ("state dropped") or when it has had no open streams/bridges for
/// `idle_timeout` ("idle"). `on_tick` runs after the liveness checks (TUIC's
/// heartbeat datagram); returning false ends the loop.
pub(crate) fn spawn_conn_reaper(
    conn: Connection,
    open: Weak<AtomicUsize>,
    last_activity: Weak<AtomicU64>,
    interval: Duration,
    idle_timeout: Duration,
    on_tick: Option<ReaperTick>,
) {
    let _ = crate::runtime::spawn_owned(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.tick().await;
        loop {
            ticker.tick().await;
            if conn.close_reason().is_some() {
                break;
            }
            let (Some(open), Some(last)) = (open.upgrade(), last_activity.upgrade()) else {
                // Protocol state dropped: nothing can use this connection.
                conn.close(VarInt::from_u32(0), b"state dropped");
                break;
            };
            let idle = now_secs().saturating_sub(last.load(Ordering::Relaxed));
            if open.load(Ordering::Relaxed) == 0 && idle > idle_timeout.as_secs() {
                conn.close(VarInt::from_u32(0), b"idle");
                break;
            }
            if let Some(on_tick) = &on_tick
                && !on_tick(&conn)
            {
                break;
            }
        }
    });
}

/// Shared TCP-over-QUIC dial skeleton (TUIC/Hysteria2). The returned
/// stream decrements the connection's open counter on drop.
pub(crate) async fn dial_quic_stream<S, Connect, Fut, Make, MakeFut>(
    client: &QuicClient<S>,
    connect: Connect,
    connect_timeout: Duration,
    make: Make,
    retryable: impl Fn(&anyhow::Error) -> bool,
    proto: &'static str,
) -> anyhow::Result<QuicBiStream>
where
    S: QuicConnState,
    Connect: Fn(Duration) -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<(Connection, Arc<S>)>>,
    Make: Fn(Connection) -> MakeFut,
    MakeFut: std::future::Future<Output = anyhow::Result<(SendStream, RecvStream)>>,
{
    let mut last_err: Option<anyhow::Error> = None;
    for attempt in 0..2 {
        let (conn, state) = connect(connect_timeout).await?;
        state.touch();
        let observation = honk_transport::session::ObservedSessionOpen::start();
        match make(conn.clone()).await.map_err(quic_carrier_error) {
            Ok((send, recv)) => {
                observation.finish(crate::runtime::flow_observation::SessionEvent::OpenSucceeded);
                let open = Arc::clone(state.open_counter());
                open.fetch_add(1, Ordering::Relaxed);
                let stream_state = Arc::clone(&state);
                let stream = QuicBiStream::new(send, recv).with_on_drop(move || {
                    open.fetch_sub(1, Ordering::Relaxed);
                    let _state_kept_alive_under_this_stream = &stream_state;
                });
                return Ok(stream);
            }
            Err(e) if retryable(&e) => {
                observation.finish(crate::runtime::flow_observation::SessionEvent::OpenFailed);
                debug!("{proto}: stream open failed (attempt {attempt}): {e}");
                client.invalidate(&conn).await;
                last_err = Some(e);
            }
            Err(e) => {
                observation.finish(crate::runtime::flow_observation::SessionEvent::OpenRefused);
                return Err(e);
            }
        }
    }
    Err(last_err.expect("loop runs at least once"))
}
