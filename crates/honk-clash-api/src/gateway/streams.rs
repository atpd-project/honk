use super::{ClashState, MaybeWs, STREAM_CHANNEL_CAPACITY, StreamSamplers, error_response, logs};
use axum::{
    body::Body,
    extract::{
        Path, Query, State,
        ws::{Message, WebSocket},
    },
    http::{StatusCode, header},
    response::{IntoResponse, Json, Response},
};
use bytes::Bytes;
use std::sync::{Arc, Weak};
use std::time::Duration;

const CONNECTION_INTERVAL_BUCKETS_MS: [u64; 9] =
    [100, 200, 500, 1_000, 2_000, 5_000, 10_000, 30_000, 60_000];

#[derive(Debug, serde::Deserialize)]
pub(super) struct ConnectionsQuery {
    /// WS push interval in milliseconds (default 1000).
    #[serde(default)]
    interval: Option<u64>,
}

/// Build the clash connections document from the tracker snapshot.
fn connections_json(s: &ClashState) -> serde_json::Value {
    connections_json_tracker(&s.connection_tracker)
}

fn connection_addr_parts(raw: &str) -> (String, String) {
    raw.parse::<std::net::SocketAddr>()
        .map(|addr| (addr.ip().to_string(), addr.port().to_string()))
        .unwrap_or_default()
}

fn connections_json_tracker(
    tracker: &honk_core::connection_tracker::ConnectionTracker,
) -> serde_json::Value {
    let snapshots = tracker.snapshot();
    let connections: Vec<serde_json::Value> = snapshots
        .iter()
        .map(|e| {
            let (src_ip, src_port) = connection_addr_parts(&e.source);
            let (dst_ip, dst_port) = connection_addr_parts(&e.destination);
            let start = std::time::SystemTime::now()
                .checked_sub(e.start_time.elapsed())
                .map(|time| {
                    jiff::Timestamp::try_from(time)
                        .unwrap_or(jiff::Timestamp::UNIX_EPOCH)
                        .to_string()
                })
                .unwrap_or_default();

            let mut metadata = serde_json::json!({
                "network": &e.network,
                "type": &e.network,
                "sourceIP": src_ip,
                "destinationIP": dst_ip,
                "sourcePort": src_port,
                "destinationPort": dst_port,
                "host": e.domain.clone().unwrap_or_default(),
                "dnsMode": "normal",
            });
            // mihomo always emits both process keys (empty when unattributed);
            // zashboard's accessor does processPath.replace(...) unguarded, so
            // omitting them breaks its connection detail dialog.
            metadata["process"] = serde_json::Value::String(e.process.clone().unwrap_or_default());
            metadata["processPath"] =
                serde_json::Value::String(e.process_path.clone().unwrap_or_default());

            serde_json::json!({
                "id": e.id,
                "metadata": metadata,
                "upload": e.upload,
                "download": e.download,
                "start": start,
                "chains": e.chains,
                "rule": e.rule,
                "rulePayload": e.rule_payload,
            })
        })
        .collect();

    let (active_upload, active_download) = snapshots.iter().fold((0u64, 0u64), |(up, down), e| {
        (up + e.upload, down + e.download)
    });
    let (closed_upload, closed_download) = tracker.closed_totals();
    let upload = closed_upload.saturating_add(active_upload);
    let download = closed_download.saturating_add(active_download);
    serde_json::json!({
        "downloadTotal": download,
        "uploadTotal": upload,
        "connections": connections,
        "memory": rss_bytes(),
    })
}

pub(super) async fn get_connections(
    State(s): State<Arc<ClashState>>,
    Query(query): Query<ConnectionsQuery>,
    ws: MaybeWs,
) -> Response {
    if let Some(ws) = ws.0 {
        let interval = normalize_connection_interval(query.interval);
        return ws.on_upgrade(move |socket| connections_ws(socket, s, interval));
    }
    Json(connections_json(&s)).into_response()
}

/// Push the full connections snapshot every `interval` until the client
/// disconnects.
async fn connections_ws(mut socket: WebSocket, s: Arc<ClashState>, interval: Duration) {
    let mut frames = connection_sampler(&s, interval);
    loop {
        match frames.recv().await {
            Ok(frame) => {
                if socket
                    .send(Message::Text(
                        std::str::from_utf8(frame.as_ref())
                            .expect("connections JSON is UTF-8")
                            .into(),
                    ))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
        }
    }
}

fn normalize_connection_interval(requested_ms: Option<u64>) -> Duration {
    let requested_ms = requested_ms.unwrap_or(1_000);
    let bucket_ms = CONNECTION_INTERVAL_BUCKETS_MS
        .iter()
        .copied()
        .find(|bucket| requested_ms <= *bucket)
        .unwrap_or(CONNECTION_INTERVAL_BUCKETS_MS[CONNECTION_INTERVAL_BUCKETS_MS.len() - 1]);
    Duration::from_millis(bucket_ms)
}

fn connection_sampler(
    s: &Arc<ClashState>,
    interval: Duration,
) -> tokio::sync::broadcast::Receiver<Arc<Bytes>> {
    subscribe_connection_sampler(
        &s.stream_samplers,
        Arc::clone(&s.connection_tracker),
        interval,
    )
}

fn subscribe_connection_sampler(
    samplers: &Arc<StreamSamplers>,
    tracker: Arc<honk_core::connection_tracker::ConnectionTracker>,
    interval: Duration,
) -> tokio::sync::broadcast::Receiver<Arc<Bytes>> {
    match samplers.connections.entry(interval) {
        dashmap::mapref::entry::Entry::Occupied(entry) => entry.get().subscribe(),
        dashmap::mapref::entry::Entry::Vacant(entry) => {
            let (tx, receiver) =
                tokio::sync::broadcast::channel::<Arc<Bytes>>(STREAM_CHANNEL_CAPACITY);
            entry.insert(tx.clone());
            spawn_connection_sampler(Arc::downgrade(samplers), tracker, interval, tx);
            receiver
        }
    }
}

struct ConnectionSamplerTaskGuard {
    samplers: Weak<StreamSamplers>,
    interval: Duration,
    tx: tokio::sync::broadcast::Sender<Arc<Bytes>>,
}

impl Drop for ConnectionSamplerTaskGuard {
    fn drop(&mut self) {
        if let Some(samplers) = self.samplers.upgrade() {
            samplers
                .connections
                .remove_if(&self.interval, |_, current| current.same_channel(&self.tx));
        }
    }
}

fn spawn_connection_sampler(
    samplers: Weak<StreamSamplers>,
    tracker: Arc<honk_core::connection_tracker::ConnectionTracker>,
    interval: Duration,
    tx: tokio::sync::broadcast::Sender<Arc<Bytes>>,
) {
    tokio::spawn(async move {
        let _task_guard = ConnectionSamplerTaskGuard {
            samplers: Weak::clone(&samplers),
            interval,
            tx: tx.clone(),
        };
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            if tx.receiver_count() == 0 {
                let Some(samplers) = samplers.upgrade() else {
                    break;
                };
                if samplers
                    .connections
                    .remove_if(&interval, |_, current| {
                        current.same_channel(&tx) && current.receiver_count() == 0
                    })
                    .is_some()
                {
                    break;
                }
            }
            let frame = Arc::new(Bytes::from(connections_json_tracker(&tracker).to_string()));
            let _ = tx.send(frame);
        }
    });
}

pub(super) async fn delete_connections(State(s): State<Arc<ClashState>>) -> StatusCode {
    let summary = s
        .connection_tracker
        .close_matching(None, None, usize::MAX)
        .await
        .expect("all current tracked entries fit usize");
    if summary.failed {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::NO_CONTENT
    }
}

pub(super) async fn delete_connection(
    State(s): State<Arc<ClashState>>,
    Path(id): Path<String>,
) -> StatusCode {
    match s.connection_tracker.close_id(&id).await {
        honk_core::connection_tracker::CloseOutcome::Closed
        | honk_core::connection_tracker::CloseOutcome::Gone => StatusCode::NO_CONTENT,
        honk_core::connection_tracker::CloseOutcome::NotClosable => StatusCode::CONFLICT,
        honk_core::connection_tracker::CloseOutcome::Failed => StatusCode::SERVICE_UNAVAILABLE,
    }
}

async fn traffic_totals(s: &ClashState) -> (u64, u64) {
    traffic_totals_stats(&s.stats)
}

fn traffic_totals_stats(stats: &honk_core::stats::StatsManager) -> (u64, u64) {
    stats.snapshot().values().fold((0, 0), |(up, down), value| {
        (up + value.tx_bytes, down + value.rx_bytes)
    })
}

pub(super) async fn get_traffic(State(s): State<Arc<ClashState>>, ws: MaybeWs) -> Response {
    let Some(ws) = ws.0 else {
        return chunked_json_response(traffic_chunk_stream(s));
    };
    ws.on_upgrade(move |socket| traffic_ws(socket, s))
}

async fn stream_ws_frames(
    mut socket: WebSocket,
    mut frames: tokio::sync::broadcast::Receiver<Arc<Bytes>>,
) {
    loop {
        match frames.recv().await {
            Ok(frame) => {
                if socket
                    .send(Message::Text(
                        std::str::from_utf8(frame.as_ref())
                            .expect("sampler JSON is UTF-8")
                            .into(),
                    ))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
        }
    }
}

async fn traffic_ws(socket: WebSocket, s: Arc<ClashState>) {
    ensure_traffic_sampler(&s);
    stream_ws_frames(socket, s.stream_samplers.traffic.subscribe()).await
}

fn ensure_traffic_sampler(s: &Arc<ClashState>) {
    if s.stream_samplers
        .traffic_started
        .swap(true, std::sync::atomic::Ordering::AcqRel)
    {
        return;
    }
    let state = Arc::clone(s);
    let tx = state.stream_samplers.traffic.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut previous = traffic_totals(&state).await;
        loop {
            tick.tick().await;
            if tx.receiver_count() == 0 {
                continue;
            }
            let current = traffic_totals(&state).await;
            let frame = Arc::new(Bytes::from(
                serde_json::json!({
                    "up": current.0.saturating_sub(previous.0),
                    "down": current.1.saturating_sub(previous.1),
                })
                .to_string(),
            ));
            let _ = tx.send(frame);
            previous = current;
        }
    });
}

fn rss_bytes() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix("VmRSS:")?
                    .trim()
                    .strip_suffix(" kB")?
                    .parse::<u64>()
                    .ok()
            })
        })
        .unwrap_or(0)
        * 1024
}

pub(super) async fn get_memory(State(s): State<Arc<ClashState>>, ws: MaybeWs) -> Response {
    ensure_memory_sampler(&s);
    let Some(ws) = ws.0 else {
        return chunked_json_response(sampler_chunk_stream(s.stream_samplers.memory.subscribe()));
    };
    ws.on_upgrade(move |socket| stream_ws_frames(socket, s.stream_samplers.memory.subscribe()))
}

fn ensure_memory_sampler(s: &Arc<ClashState>) {
    if s.stream_samplers
        .memory_started
        .swap(true, std::sync::atomic::Ordering::AcqRel)
    {
        return;
    }
    let tx = s.stream_samplers.memory.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            if tx.receiver_count() == 0 {
                continue;
            }
            let frame = Arc::new(Bytes::from(
                serde_json::json!({
                    "inuse": rss_bytes(),
                    "oslimit": 0,
                })
                .to_string(),
            ));
            let _ = tx.send(frame);
        }
    });
}

/// Chunked-HTTP fallback for `/traffic`: the same per-second delta frames
/// as the WS stream, one JSON document per line.
fn traffic_chunk_stream(
    s: Arc<ClashState>,
) -> impl futures::Stream<Item = Result<Bytes, std::io::Error>> + Send + 'static {
    ensure_traffic_sampler(&s);
    sampler_chunk_stream(s.stream_samplers.traffic.subscribe())
}

fn sampler_chunk_stream(
    receiver: tokio::sync::broadcast::Receiver<Arc<Bytes>>,
) -> impl futures::Stream<Item = Result<Bytes, std::io::Error>> + Send + 'static {
    futures::stream::unfold(receiver, |mut receiver| async move {
        loop {
            match receiver.recv().await {
                Ok(frame) => {
                    let mut line = Vec::with_capacity(frame.len() + 1);
                    line.extend_from_slice(frame.as_ref());
                    line.push(b'\n');
                    return Some((Ok(Bytes::from(line)), receiver));
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
            }
        }
    })
}

/// Wrap a JSON-lines stream into a chunked `application/json` response.
fn chunked_json_response<S>(stream: S) -> Response
where
    S: futures::Stream<Item = Result<Bytes, std::io::Error>> + Send + 'static,
{
    Response::builder()
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from_stream(stream))
        .expect("chunked stream response")
}

#[derive(Debug, serde::Deserialize)]
pub(super) struct LogsQuery {
    #[serde(default)]
    level: Option<String>,
}

pub(super) async fn get_logs(
    State(s): State<Arc<ClashState>>,
    Query(query): Query<LogsQuery>,
    ws: MaybeWs,
) -> Response {
    let level_text = query.level.as_deref().unwrap_or("info");
    let Some(level) = logs::parse_level(level_text) else {
        return error_response(StatusCode::BAD_REQUEST, "invalid log level");
    };
    let subscription = s.log_handle.subscribe(level);
    let Some(ws) = ws.0 else {
        return chunked_json_response(logs_chunk_stream(subscription));
    };
    ws.on_upgrade(move |socket| logs_ws(socket, subscription))
}

/// Stream broadcast log events as `{"type": level, "payload": line}`.
async fn logs_ws(mut socket: WebSocket, mut subscription: logs::LogSubscription) {
    loop {
        match subscription.recv().await {
            Ok(event) => {
                if !subscription.includes(event.level) {
                    continue;
                }
                let msg = serde_json::json!({
                    "type": event.level.as_str().to_lowercase(),
                    "payload": event.payload,
                });
                if socket
                    .send(Message::Text(msg.to_string().into()))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
        }
    }
}

/// Chunked-HTTP fallback for `/logs`: the same event documents as the WS
/// stream, one JSON object per line.
fn logs_chunk_stream(
    subscription: logs::LogSubscription,
) -> impl futures::Stream<Item = Result<Bytes, std::io::Error>> + Send + 'static {
    futures::stream::unfold(subscription, |mut subscription| async move {
        loop {
            match subscription.recv().await {
                Ok(event) => {
                    if !subscription.includes(event.level) {
                        continue;
                    }
                    let line = format!(
                        "{}\n",
                        serde_json::json!({
                            "type": event.level.as_str().to_lowercase(),
                            "payload": event.payload,
                        })
                    );
                    return Some((Ok(Bytes::from(line)), subscription));
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
            }
        }
    })
}

#[cfg(test)]
mod sampler_tests {
    use super::*;

    #[test]
    fn connection_intervals_use_bounded_ceiling_buckets() {
        let cases = [
            (None, 1_000),
            (Some(0), 100),
            (Some(100), 100),
            (Some(101), 200),
            (Some(201), 500),
            (Some(999), 1_000),
            (Some(1_001), 2_000),
            (Some(2_001), 5_000),
            (Some(5_001), 10_000),
            (Some(10_001), 30_000),
            (Some(30_001), 60_000),
            (Some(u64::MAX), 60_000),
        ];
        for (requested, expected_ms) in cases {
            assert_eq!(
                normalize_connection_interval(requested),
                Duration::from_millis(expected_ms)
            );
        }
    }

    #[tokio::test]
    async fn concurrent_subscribers_share_one_sampler_and_idle_task_is_reclaimed() {
        const SUBSCRIBERS: usize = 16;
        let samplers = Arc::new(StreamSamplers::new());
        let tracker = Arc::new(honk_core::connection_tracker::ConnectionTracker::new());
        let barrier = Arc::new(tokio::sync::Barrier::new(SUBSCRIBERS));
        let interval = Duration::from_millis(10);
        let mut tasks = Vec::with_capacity(SUBSCRIBERS);

        for _ in 0..SUBSCRIBERS {
            let samplers = Arc::clone(&samplers);
            let tracker = Arc::clone(&tracker);
            let barrier = Arc::clone(&barrier);
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                subscribe_connection_sampler(&samplers, tracker, interval)
            }));
        }

        let mut receivers = Vec::with_capacity(SUBSCRIBERS);
        for task in tasks {
            receivers.push(task.await.unwrap());
        }
        assert_eq!(samplers.connections.len(), 1);
        assert_eq!(
            samplers
                .connections
                .get(&interval)
                .unwrap()
                .receiver_count(),
            SUBSCRIBERS
        );
        for receiver in &mut receivers {
            tokio::time::timeout(Duration::from_millis(100), receiver.recv())
                .await
                .expect("shared sampler frame")
                .unwrap();
        }

        drop(receivers);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(samplers.connections.is_empty());
    }

    #[tokio::test]
    async fn reconnect_after_reclamation_uses_a_new_live_channel() {
        let samplers = Arc::new(StreamSamplers::new());
        let tracker = Arc::new(honk_core::connection_tracker::ConnectionTracker::new());
        let interval = Duration::from_millis(10);
        let mut first = subscribe_connection_sampler(&samplers, Arc::clone(&tracker), interval);
        let old_tx = samplers.connections.get(&interval).unwrap().clone();
        tokio::time::timeout(Duration::from_millis(100), first.recv())
            .await
            .expect("first sampler frame")
            .unwrap();
        drop(first);

        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(samplers.connections.is_empty());

        let mut second = subscribe_connection_sampler(&samplers, tracker, interval);
        let new_tx = samplers.connections.get(&interval).unwrap().clone();
        assert!(!old_tx.same_channel(&new_tx));
        tokio::time::timeout(Duration::from_millis(100), second.recv())
            .await
            .expect("replacement sampler frame")
            .unwrap();
    }
}
