//! Shared QUIC client plumbing for QUIC-based proxy protocols.
//!
//! Used by the TUIC v5 and Hysteria2 outbounds.

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::anyhow;
use parking_lot::Mutex as SyncMutex;
use quinn::congestion;
use quinn::{ClientConfig, Connection, Endpoint, RecvStream, TransportConfig, VarInt};
use tokio::sync::Mutex;
use tracing::warn;

use crate::transport_quality::TransportQuality;

pub mod boring;
mod client;
mod endpoint;
mod flow_control;
mod metrics;
mod path_health;
mod stream;

use metrics::QuicClientConnectionMonitor;

pub(crate) use endpoint::client_endpoint_with_dialer;
#[cfg(target_os = "linux")]
pub(crate) use endpoint::gso_transmit_segments;
pub(crate) use endpoint::{
    MAX_QUIC_GSO_SEGMENTS, clamp_quic_payload_size, endpoint_config_with_mtu, quic_gso_enabled,
};
pub use endpoint::{
    client_endpoint, client_endpoint_with_mtu, client_endpoint_with_owner_and_tasks,
    marked_udp_socket,
};
#[cfg(windows)]
pub(crate) use endpoint::{client_endpoint_with_runtime, on_quic_thread, quic_thread};
pub use metrics::{
    QuicConnectionMonitor, QuicStatsSnapshot, monitor_quic_connection, quic_stats_snapshot,
    record_quic_path_stall, record_quic_send_timeout,
};
pub(crate) use path_health::spawn_quic_path_watchdog;
pub use stream::QuicBiStream;
pub(crate) use stream::{QuicConnState, dial_quic_stream, exporter_auth, spawn_conn_reaper};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BbrProfile {
    #[default]
    Standard,
    Conservative,
    Aggressive,
}

impl BbrProfile {
    pub fn parse(value: Option<&str>) -> Self {
        match value.map(str::trim) {
            Some(v) if v.eq_ignore_ascii_case("conservative") => Self::Conservative,
            Some(v) if v.eq_ignore_ascii_case("aggressive") => Self::Aggressive,
            _ => Self::Standard,
        }
    }

    fn scale(self, value: u64) -> u64 {
        match self {
            Self::Standard => value,
            Self::Conservative => value.saturating_mul(7) / 8,
            Self::Aggressive => value.saturating_mul(5) / 4,
        }
    }
}

/// Map a congestion-control name (`cubic` / `new_reno` / `bbr`, as used by
/// sing-box and dae node configs) to a quinn controller factory.
///
/// `bbr` builds quinn's original BBR or BBRv3, chosen process-wide by
/// `HONK_QUIC_BBR`. Unknown names fall back to cubic with a warning (all
/// algorithms are provided by quinn-proto itself).
pub fn congestion_factory(
    name: Option<&str>,
) -> Arc<dyn congestion::ControllerFactory + Send + Sync> {
    congestion_factory_with_bbr_profile(name, None, BbrProfile::Standard)
}

pub(crate) fn congestion_factory_with_initial_window(
    name: Option<&str>,
    initial_window: Option<u64>,
) -> Arc<dyn congestion::ControllerFactory + Send + Sync> {
    congestion_factory_with_bbr_profile(name, initial_window, BbrProfile::Standard)
}

pub(crate) fn congestion_factory_with_bbr_profile(
    name: Option<&str>,
    initial_window: Option<u64>,
    bbr_profile: BbrProfile,
) -> Arc<dyn congestion::ControllerFactory + Send + Sync> {
    match name.unwrap_or("cubic") {
        "cubic" => {
            let mut cfg = congestion::CubicConfig::default();
            if let Some(window) = initial_window {
                cfg.initial_window(window);
            }
            Arc::new(cfg)
        }
        "new_reno" => {
            let mut cfg = congestion::NewRenoConfig::default();
            if let Some(window) = initial_window {
                cfg.initial_window(window);
            }
            Arc::new(cfg)
        }
        "bbr" => {
            let effective_iw = initial_window.map(|w| bbr_profile.scale(w));
            let base: Arc<dyn congestion::ControllerFactory + Send + Sync> = match *BBR_VARIANT {
                BbrVariant::V1 => {
                    let mut cfg = congestion::BbrConfig::default();
                    if let Some(window) = effective_iw {
                        cfg.initial_window(window);
                    }
                    Arc::new(cfg)
                }
                BbrVariant::V3 => {
                    let mut cfg = congestion::Bbr3Config::default();
                    cfg.initial_window(
                        effective_iw.unwrap_or_else(|| bbr_profile.scale(64 * 1024)),
                    );
                    Arc::new(cfg)
                }
            };
            if bbr_profile == BbrProfile::Standard {
                base
            } else {
                Arc::new(BbrProfileFactory {
                    inner: base,
                    profile: bbr_profile,
                })
            }
        }
        other => {
            warn!("unknown QUIC congestion control '{other}', falling back to cubic");
            Arc::new(congestion::CubicConfig::default())
        }
    }
}

struct BbrProfileFactory {
    inner: Arc<dyn congestion::ControllerFactory + Send + Sync>,
    profile: BbrProfile,
}

impl congestion::ControllerFactory for BbrProfileFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn congestion::Controller> {
        Box::new(BbrProfileController {
            inner: Arc::clone(&self.inner).build(now, current_mtu),
            profile: self.profile,
        })
    }
}

struct BbrProfileController {
    inner: Box<dyn congestion::Controller>,
    profile: BbrProfile,
}

impl congestion::Controller for BbrProfileController {
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        self.inner.on_ack(now, sent, bytes, app_limited, rtt);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.inner
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.inner.on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        self.profile.scale(self.inner.window()).max(4 * 1200)
    }

    fn metrics(&self) -> congestion::ControllerMetrics {
        let mut metrics = self.inner.metrics();
        metrics.congestion_window = self.profile.scale(metrics.congestion_window).max(4 * 1200);
        metrics.pacing_rate = metrics
            .pacing_rate
            .map(|r| self.profile.scale(r).max(65_536 * 8));
        metrics.pacer_rate = metrics
            .pacer_rate
            .map(|r| self.profile.scale(r).max(65_536));
        metrics
    }

    fn clone_box(&self) -> Box<dyn congestion::Controller> {
        Box::new(Self {
            inner: self.inner.clone_box(),
            profile: self.profile,
        })
    }

    fn initial_window(&self) -> u64 {
        self.profile
            .scale(self.inner.initial_window())
            .max(4 * 1200)
    }

    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BbrVariant {
    V1,
    V3,
}

/// quinn's original BBR ignores loss, and quinn-proto ≥0.11.16 receivers abort
/// its uploads on high-BDP paths ("too many gaps in stream buffer"). On real
/// Hysteria2 paths it delivered the same upload rate as BBRv3 while losing
/// over half of what it sent, so BBRv3 is the default and `v1` stays a fallback.
const DEFAULT_BBR: BbrVariant = BbrVariant::V3;

/// `HONK_QUIC_BBR=v1|v3`, read once; any other value warns and keeps the default.
static BBR_VARIANT: LazyLock<BbrVariant> = LazyLock::new(|| match std::env::var("HONK_QUIC_BBR") {
    Ok(value) if !value.trim().is_empty() => parse_bbr_variant(&value).unwrap_or_else(|| {
        warn!(value = %value, "unrecognized HONK_QUIC_BBR, using the default BBR");
        DEFAULT_BBR
    }),
    _ => DEFAULT_BBR,
});

fn parse_bbr_variant(value: &str) -> Option<BbrVariant> {
    match value.trim() {
        value if value.eq_ignore_ascii_case("v1") => Some(BbrVariant::V1),
        value if value.eq_ignore_ascii_case("v3") => Some(BbrVariant::V3),
        _ => None,
    }
}

/// HKDF-Expand-Label (RFC 8446 §7.1) with the empty context QUIC uses
/// (RFC 9001 §5.1); `label` excludes the `tls13 ` prefix. Labels over 249
/// bytes and outputs over 65535 bytes do not fit the encoding.
pub fn hkdf_expand_label<H: hkdf::HmacImpl>(
    prk: &hkdf::GenericHkdf<H>,
    label: &[u8],
    out: &mut [u8],
) -> Result<(), hkdf::InvalidLength> {
    const PREFIX: &[u8] = b"tls13 ";
    let length = u16::try_from(out.len()).map_err(|_| hkdf::InvalidLength)?;
    let label_len = u8::try_from(PREFIX.len() + label.len()).map_err(|_| hkdf::InvalidLength)?;
    prk.expand_multi_info(
        &[&length.to_be_bytes(), &[label_len], PREFIX, label, &[0]],
        out,
    )
}

/// Fixed-rate "brutal" sender (hysteria2 parity): paces at a constant rate
/// and ignores loss entirely. The pacer releases packets at `rate`, and the
/// window of `rate × RTT` bounds the data in flight — the same shape as
/// apernet's brutal sender, whose congestion window is `SendBPS × RTT`.
#[derive(Debug)]
pub struct BrutalConfig {
    /// Target send rate in bytes per second.
    bytes_per_second: u64,
}

impl BrutalConfig {
    /// Build a factory for a target rate in bits per second (hysteria2
    /// bandwidth configs are in bps; 1 Mbps = 1e6 bps).
    pub fn from_bps(bps: u64) -> Self {
        Self {
            bytes_per_second: bps / 8,
        }
    }
}

impl congestion::ControllerFactory for BrutalConfig {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn congestion::Controller> {
        Box::new(Brutal {
            rate: self.bytes_per_second,
            // RFC 9002 initial RTT; refined by the first ACK.
            rtt: Duration::from_millis(333),
            mtu: current_mtu,
        })
    }
}
#[derive(Debug, Clone)]
struct Brutal {
    /// Target send rate, bytes per second.
    rate: u64,
    /// Latest smoothed RTT estimate.
    rtt: Duration,
    mtu: u16,
}

impl Brutal {
    #[cfg(test)]
    fn bdp(&self) -> u64 {
        self.bdp_for(self.rate)
    }

    fn bdp_for(&self, rate: u64) -> u64 {
        (u128::from(rate).saturating_mul(self.rtt.as_micros()) / 1_000_000)
            .min(u128::from(u64::MAX)) as u64
    }

    fn window_for(&self, rate: u64) -> u64 {
        self.bdp_for(rate).max(10 * u64::from(self.mtu))
    }

    fn metrics_for(&self, rate: u64) -> congestion::ControllerMetrics {
        // ControllerMetrics is #[non_exhaustive]: no struct literals outside
        // the crate, mutate a default value instead.
        let mut metrics = congestion::ControllerMetrics::default();
        metrics.congestion_window = self.window_for(rate);
        metrics.pacing_rate = Some(rate.saturating_mul(8));
        metrics.pacer_rate = Some(rate);
        metrics
    }
}

impl congestion::Controller for Brutal {
    fn on_ack(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _bytes: u64,
        _app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        self.rtt = rtt.get();
    }

    /// Brutal never slows down for loss or ECN — that is its entire point.
    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        _lost_bytes: u64,
    ) {
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu;
    }

    fn window(&self) -> u64 {
        self.window_for(self.rate)
    }

    fn metrics(&self) -> congestion::ControllerMetrics {
        self.metrics_for(self.rate)
    }

    fn clone_box(&self) -> Box<dyn congestion::Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        10 * u64::from(self.mtu)
    }

    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}

/// Dynamic congestion factory for Hysteria2: starts in fixed-rate Brutal mode
/// and applies server `Hysteria-CC-RX` (`auto` -> BBR fallback, or `min(tx, rx)`).
pub(crate) struct Hy2CongestionConfig {
    configured_bytes_per_second: u64,
    bbr: Arc<dyn congestion::ControllerFactory + Send + Sync>,
    latest_rate: SyncMutex<Option<Arc<AtomicU64>>>,
}

impl std::fmt::Debug for Hy2CongestionConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hy2CongestionConfig")
            .field(
                "configured_bytes_per_second",
                &self.configured_bytes_per_second,
            )
            .finish_non_exhaustive()
    }
}

impl Hy2CongestionConfig {
    pub(crate) fn from_bps_with_bbr_profile(bps: u64, bbr_profile: BbrProfile) -> Self {
        Self {
            configured_bytes_per_second: bps / 8,
            bbr: congestion_factory_with_bbr_profile(Some("bbr"), None, bbr_profile),
            latest_rate: SyncMutex::new(None),
        }
    }

    pub(crate) fn take_connection_rate(&self) -> Option<Arc<AtomicU64>> {
        self.latest_rate.lock().take()
    }
}

impl congestion::ControllerFactory for Hy2CongestionConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn congestion::Controller> {
        let rate = Arc::new(AtomicU64::new(self.configured_bytes_per_second));
        *self.latest_rate.lock() = Some(Arc::clone(&rate));
        Box::new(Hy2Controller {
            rate,
            brutal: Brutal {
                rate: self.configured_bytes_per_second,
                rtt: Duration::from_millis(333),
                mtu: current_mtu,
            },
            bbr: Arc::clone(&self.bbr).build(now, current_mtu),
        })
    }
}

struct Hy2Controller {
    /// Target Brutal bytes/s; `0` delegates congestion control to BBR.
    rate: Arc<AtomicU64>,
    brutal: Brutal,
    bbr: Box<dyn congestion::Controller>,
}

impl congestion::Controller for Hy2Controller {
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        self.brutal.on_ack(now, sent, bytes, app_limited, rtt);
        self.bbr.on_ack(now, sent, bytes, app_limited, rtt);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.bbr
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.brutal.on_mtu_update(new_mtu);
        self.bbr.on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        let rate = self.rate.load(Ordering::Relaxed);
        if rate > 0 {
            self.brutal.window_for(rate)
        } else {
            self.bbr.window()
        }
    }

    fn metrics(&self) -> congestion::ControllerMetrics {
        let rate = self.rate.load(Ordering::Relaxed);
        if rate > 0 {
            self.brutal.metrics_for(rate)
        } else {
            self.bbr.metrics()
        }
    }

    fn clone_box(&self) -> Box<dyn congestion::Controller> {
        Box::new(Self {
            rate: Arc::clone(&self.rate),
            brutal: self.brutal.clone(),
            bbr: self.bbr.clone_box(),
        })
    }

    fn initial_window(&self) -> u64 {
        let rate = self.rate.load(Ordering::Relaxed);
        if rate > 0 {
            self.brutal.initial_window()
        } else {
            self.bbr.initial_window()
        }
    }

    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}

const QUIC_SAMPLE_INTERVAL: Duration = Duration::from_secs(1);
/// Connection-wide QUIC delivery progress. Quinn statistics are sampled at
/// most once per second, shared by packet sends, completions and the
/// watchdog's tick.
#[derive(Debug)]
pub(crate) struct QuicPathHealth {
    ack_state: AtomicU64,
    last_acked_packets: AtomicU64,
    sampled_acked_packets: AtomicU64,
    sampled_sent_ack_eliciting_packets: AtomicU64,
    waiting_sent_baseline: AtomicU64,
    waiting_acked_baseline: AtomicU64,
    unacked_since_ms: AtomicU64,
    last_sample_ms: AtomicU64,
    send_timeout_ms: AtomicU64,
    path_stall_timeout_ms: AtomicU64,
    path_stalled: AtomicBool,
    telemetry_enabled: AtomicBool,
}

#[derive(Debug, Default)]
struct AdaptiveFlowProfile {
    connection_receive_floor: u64,
    stream_receive_floor: u64,
    send_floor: u64,
    last_connection_receive_adjust_ms: Option<u64>,
    last_stream_receive_adjust_ms: Option<u64>,
    last_send_adjust_ms: Option<u64>,
}

#[derive(Debug, Default)]
pub(crate) struct AdaptiveFlowProfiles(SyncMutex<[AdaptiveFlowProfile; 2]>);

#[derive(Debug, Default)]
struct QuicMetricTotals {
    sent_packets: AtomicU64,
    ack_frames: AtomicU64,
    lost_packets: AtomicU64,
    sent_plpmtud_probes: AtomicU64,
    lost_plpmtud_probes: AtomicU64,
    black_holes: AtomicU64,
    congestion_events: AtomicU64,
    flow_received_bytes: AtomicU64,
    flow_sent_bytes: AtomicU64,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    tx_datagrams: AtomicU64,
    rx_datagrams: AtomicU64,
    tx_ios: AtomicU64,
    rx_ios: AtomicU64,
    transport_tx_would_block: AtomicU64,
    transport_rx_drops: AtomicU64,
    transport_tx_drops: AtomicU64,
    session_rx_drops: AtomicU64,
    send_timeouts: AtomicU64,
    path_stalls: AtomicU64,
}

#[derive(Debug)]
struct QuicMetricEntry {
    stats: quinn::ConnectionStats,
}

#[derive(Debug, Default)]
struct QuicMetrics {
    entries: SyncMutex<HashMap<u64, QuicMetricEntry>>,
    next_id: AtomicU64,
    totals: QuicMetricTotals,
}

#[derive(Debug, Default)]
struct QuicMetricTracker {
    id: Option<u64>,
    closed_received_bytes: Option<u64>,
    finished: bool,
}

/// Caller-tunable options for [`client_config`]. Everything defaults to the
/// quinn/cubic behavior; protocol handlers override only what they need.
#[derive(Clone, Default)]
pub struct QuicClientOptions {
    /// Congestion controller; `None` = cubic. Use [`congestion_factory`] for
    /// named algorithms or [`BrutalConfig`] for hysteria2's fixed-rate sender.
    pub congestion: Option<Arc<dyn congestion::ControllerFactory + Send + Sync>>,
    /// QUIC keep-alive interval.
    pub keep_alive: Option<Duration>,
    /// Initial per-stream receive window, bytes.
    pub stream_receive_window: Option<u64>,
    /// Initial connection-level receive window, bytes.
    pub conn_receive_window: Option<u64>,
    /// Disable QUIC path MTU discovery.
    pub disable_mtu_discovery: bool,
    /// UDP payload size (NOT link MTU): applied as the send-side
    /// `initial_mtu` and the PMTUD upper bound; the endpoint's
    /// `max_udp_payload_size` (receive advertisement) is set separately by
    /// the protocol handler from the same node field.
    pub max_udp_payload_size: Option<u16>,
    /// Optional initial RTT estimate before the first ACK arrives.
    pub initial_rtt: Option<Duration>,
    /// Optional SubjectPublicKeyInfo (SPKI) SHA-256 pin (Cloudflare WARP MASQUE).
    pub pin_spki_sha256: Option<[u8; 32]>,
    /// Optional mTLS client certificate PEM.
    pub client_cert_pem: Option<Vec<u8>>,
    /// Optional mTLS client private key PEM.
    pub client_key_pem: Option<Vec<u8>>,
}

impl QuicClientOptions {
    /// Options with a named congestion controller (`cubic`/`new_reno`/`bbr`).
    pub fn with_congestion(name: Option<&str>) -> Self {
        Self {
            congestion: Some(congestion_factory(name)),
            ..Default::default()
        }
    }
}

/// Assemble a quinn [`ClientConfig`] for a proxy protocol.
///
/// - `alpn`: ALPN protocol list required by the protocol (TUIC: `tuic`,
///   Hysteria2: `h3`).
/// - `options`: transport tuning, see [`QuicClientOptions`].
///
/// TLS is the BoringSSL backend in [`crate::quic::boring`] (Chrome fingerprint
/// when `tls_implementation = "utls"`, ECH when the node carries one —
/// static config, or DNS HTTPS-RR discovery when only `ech_enabled` is set,
/// pinSHA256 when `tls_pin_sha256` is set).
pub async fn client_config(
    node: &honk_config::node::Node,
    alpn: &[&[u8]],
    options: QuicClientOptions,
) -> anyhow::Result<ClientConfig> {
    let tls = node.tls().ok_or_else(|| {
        anyhow!(
            "node '{}' protocol '{}' has no QUIC TLS configuration",
            node.name,
            node.protocol().as_str()
        )
    })?;
    let is_generic_quic = node
        .transport()
        .is_some_and(|transport| transport.transport == "quic");
    if !tls.alpn.is_empty()
        && !is_generic_quic
        && node.masque().is_none()
        && !(node.is_xhttp() && tls.alpn.len() == 1 && tls.alpn[0] == "h3")
    {
        return Err(honk_config::ConfigError::Validation(
            "TCP TLS ALPN is unsupported for QUIC; use protocol-specific ALPN".into(),
        )
        .into());
    }
    let alpn_wire = alpn
        .iter()
        .flat_map(|p| std::iter::once(p.len() as u8).chain(p.iter().copied()))
        .collect::<Vec<u8>>();
    let ech = match crate::tls::load_ech_config_list(node)? {
        Some(list) => Some(Arc::new(list)),
        None if tls.uses_ech_discovery() => {
            let name = node.tls_server_name();
            crate::tls::discover_ech_config(&name).await.map(Arc::new)
        }
        None => None,
    };
    let pin_sha256 = tls
        .pin_sha256
        .as_deref()
        .map(|pin| {
            crate::tls::parse_pin_sha256(pin).ok_or_else(|| {
                anyhow!(
                    "node '{}': invalid tls_pin_sha256 (expected 64 hex chars)",
                    node.name
                )
            })
        })
        .transpose()?;
    let utls_profile = crate::tls::effective_utls_profile(tls.utls_fingerprint.as_deref())?;
    let ca_pem = crate::tls::load_pem_bundle(
        &node.name,
        &tls.certificate,
        tls.certificate_path.as_deref(),
        "certificate",
    )?;
    let (client_cert_pem, client_key_pem) = match (options.client_cert_pem, options.client_key_pem)
    {
        (Some(cert), Some(key)) => (Some(cert), Some(key)),
        _ => {
            let cert = crate::tls::load_pem_bundle(
                &node.name,
                &tls.client_certificate,
                tls.client_certificate_path.as_deref(),
                "client_certificate",
            )?;
            let key = crate::tls::load_pem_bundle(
                &node.name,
                &tls.client_key,
                tls.client_key_path.as_deref(),
                "client_key",
            )?;
            if cert.is_some() != key.is_some() {
                anyhow::bail!(
                    "node '{}': TLS mTLS requires both client_certificate and client_key",
                    node.name
                );
            }
            (cert, key)
        }
    };
    let crypto =
        crate::quic::boring::BoringQuicClientConfig::new(crate::quic::boring::BoringQuicOptions {
            alpn_wire,
            skip_cert_verify: tls.skip_cert_verify,
            disable_sni: tls.disable_sni,
            chrome: utls_profile.is_enabled(),
            utls_profile: Some(utls_profile),
            ech_config_list: ech,
            pin_sha256,
            pin_spki_sha256: options.pin_spki_sha256,
            ca_pem,
            client_cert_pem,
            client_key_pem,
            key_exchange_groups: tls.key_exchange_groups.clone(),
            ticket_key: Some(format!(
                "{}|{}|{}|{}",
                node.host(),
                node.port,
                node.tls_server_name(),
                alpn.iter()
                    .map(|p| String::from_utf8_lossy(p).into_owned())
                    .collect::<Vec<_>>()
                    .join(","),
            )),
        })?;
    let mut cfg = ClientConfig::new(Arc::new(crypto));
    let mut transport = TransportConfig::default();
    transport
        .congestion_controller_factory(
            options
                .congestion
                .unwrap_or_else(|| congestion_factory(None)),
        )
        .initial_rtt(
            options
                .initial_rtt
                .unwrap_or_else(|| Duration::from_millis(50)),
        )
        .send_window(32 * 1024 * 1024)
        .max_concurrent_uni_streams(VarInt::from_u32(4096));
    if let Some(w) = options.stream_receive_window {
        transport.stream_receive_window(VarInt::from_u64(w)?);
    }
    if let Some(w) = options.conn_receive_window {
        transport.receive_window(VarInt::from_u64(w)?);
        transport.receive_window_autotune(Some(VarInt::from_u64(
            w.max(flow_control::FLOW_CONTROL_MAX_WINDOW),
        )?));
    }
    if let Some(mtu) = options.max_udp_payload_size {
        let mtu = clamp_quic_payload_size(mtu);
        transport.initial_mtu(mtu);
        if !options.disable_mtu_discovery {
            let mut mtud = quinn::MtuDiscoveryConfig::default();
            mtud.upper_bound(mtu);
            transport.mtu_discovery_config(Some(mtud));
        }
    }
    if options.disable_mtu_discovery {
        transport.mtu_discovery_config(None);
    }
    if let Some(ka) = options.keep_alive {
        transport.keep_alive_interval(Some(ka));
    }
    cfg.transport_config(Arc::new(transport));
    Ok(cfg)
}

pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) async fn recv_read_exact(recv: &mut RecvStream, buf: &mut [u8]) -> io::Result<()> {
    recv.read_exact(buf)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::UnexpectedEof, e))
}

pub(crate) async fn survives_auth_close_window(conn: &Connection) -> bool {
    let wait = (2 * conn.rtt()).max(Duration::from_millis(2));
    tokio::select! {
        _ = conn.closed() => false,
        _ = tokio::time::sleep(wait) => conn.close_reason().is_none(),
    }
}

/// UDP fragment reassembly shared by the TUIC and Hysteria2 session bridges
/// (sing `udpDefragger` parity).
pub(crate) mod defrag;
#[cfg(test)]
mod path_health_tests;

struct TrackedConnection<C> {
    id: u64,
    connection: Connection,
    _endpoint: crate::runtime::RuntimeEndpoint,
    state: Weak<C>,
    monitor: Arc<QuicClientConnectionMonitor>,
}

struct State<C> {
    /// Endpoint of the most recent dial that completed its handshake (cleared by
    /// [`QuicClient::release_cached`]). Once that connection has closed, holding it
    /// keeps its port bound while the next dial binds, so that dial gets a different
    /// port; [`QuicClient::force_close`] also closes it.
    endpoint: Option<crate::runtime::RuntimeEndpoint>,
    conn: Option<(Connection, Arc<C>)>,
    connections: Vec<TrackedConnection<C>>,
    next_connection_id: u64,
    quality: Option<Arc<TransportQuality>>,

    /// Set by [`QuicClient::force_close`]: future dials fail instead of
    /// re-dialing into a closed client.
    closed: bool,
}

/// Per-server QUIC connection holder.
///
/// Keeps at most one active QUIC connection to the server and re-dials on
/// demand (first use, connection loss, or explicit [`QuicClient::invalidate`]).
/// **Rotation overlaps by construction**: a flow owns its `(Connection,
/// Arc<C>)` pair, so when the holder detects the connection's close reason
/// and dials a fresh one, in-flight streams/datagram flows finish on the
/// old connection while new flows land on the new one — one Active plus
/// one draining, without a hard cut. The generic `C` is the
/// protocol-specific per-connection state (demux maps, background task
/// handles, ...), built by the `setup` closure inside the single-flight
/// critical section so concurrent dialers share exactly one handshake.
pub struct QuicClient<C> {
    server_host: String,
    server_port: u16,
    server_name: String,
    config: ClientConfig,
    /// Optional custom endpoint constructor, called with the address family
    /// (`true` = IPv6) of the resolved server address. Hysteria2 uses this to
    /// run QUIC over a salamander-obfuscated socket; when unset the plain
    /// marked socket from [`client_endpoint`] is used.
    endpoint_factory: Option<Arc<dyn Fn(bool) -> io::Result<Endpoint> + Send + Sync>>,
    /// Attempt QUIC 0-RTT early-data connection when a resumed session ticket is cached.
    zero_rtt: bool,
    /// Advertised `max_udp_payload_size` cap for the default endpoint (see
    /// [`client_endpoint`] for the safe 1252 default).
    mtu: u16,
    flow_control_profiles: Arc<AdaptiveFlowProfiles>,
    state: Arc<Mutex<State<C>>>,
    task_scope: crate::runtime::TaskScope,
}
#[cfg(test)]
pub(crate) mod testutil;

#[cfg(test)]
mod brutal_tests;

#[cfg(test)]
mod client_tests;

#[cfg(test)]
mod label_tests {
    use hkdf::Hkdf;
    use sha2::Sha256;

    #[test]
    fn hkdf_expand_label_rejects_labels_beyond_the_encoding() {
        let prk = Hkdf::<Sha256>::from_prk(&[7; 32]).unwrap();
        let mut out = [0; 16];
        assert!(super::hkdf_expand_label(&prk, &[b'a'; 249], &mut out).is_ok());
        assert!(super::hkdf_expand_label(&prk, &[b'a'; 250], &mut out).is_err());
    }
}

// ---------------------------------------------------------------------------
// QUIC over a proxied UDP tunnel
// ---------------------------------------------------------------------------

mod packet_transport;

pub use packet_transport::{
    PacketTransportEndpoint, packet_transport_endpoint, packet_transport_endpoint_with_metrics,
    quic_handshake_probe,
};
