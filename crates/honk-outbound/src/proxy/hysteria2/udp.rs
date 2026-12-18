use super::*;

/// Framed UDP transport over the shared Hysteria2 QUIC connection: UDP
/// message datagrams go straight onto the connection and inbound datagrams
/// arrive through the session demux queue.
pub struct Hy2UdpTransport {
    pub(super) state: Arc<Hy2ConnState>,
    pub(super) session_id: u32,
    pub(super) packet_id: AtomicU16,
    pub(super) receive: tokio::sync::Mutex<UdpReceive>,
    pub(super) addr: String,
    pub(super) target_domain_len: Option<usize>,
    pub(super) max_datagram: usize,
    pub(super) target: SocketAddr,
    pub(super) request_observer:
        parking_lot::Mutex<Option<crate::runtime::flow_observation::FlowObserver>>,
}

pub(super) struct UdpReceive {
    rx: mpsc::Receiver<UdpInbound>,
    defrag: Defragmenter,
}

impl UdpReceive {
    pub(super) fn new(rx: mpsc::Receiver<UdpInbound>) -> Self {
        Self {
            rx,
            defrag: Defragmenter::new(MAX_UDP_SIZE),
        }
    }
}

pub(super) use honk_proto_hysteria2::PreparedPackets;

impl std::fmt::Debug for Hy2UdpTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hy2UdpTransport")
            .field("session_id", &self.session_id)
            .field("target", &self.target)
            .finish()
    }
}

impl Drop for Hy2UdpTransport {
    fn drop(&mut self) {
        self.state.sessions.lock().remove(&self.session_id);
        self.state.open.fetch_sub(1, Ordering::Relaxed);
    }
}

#[async_trait]
impl PacketTransport for Hy2UdpTransport {
    fn relay_addr(&self) -> SocketAddr {
        self.target
    }
    fn allows_full_cone_replies(&self) -> bool {
        true
    }
    fn send_timeout(&self) -> Duration {
        self.state.path_health.send_timeout()
    }
    fn record_quic_send_started(&self) -> QuicSendToken {
        self.state.path_health.record_send_started(&self.state.conn)
    }
    fn record_quic_send_success(&self, token: QuicSendToken) {
        self.state
            .path_health
            .record_send_success(token, &self.state.conn);
    }
    fn record_quic_send_timeout(&self, token: QuicSendToken) {
        if self
            .state
            .path_health
            .record_send_timeout(token, &self.state.conn)
        {
            crate::quic::record_quic_send_timeout();
        }
    }
    fn record_quic_send_failure(&self, token: QuicSendToken) {
        self.state.path_health.record_send_failure(token);
    }

    fn quic_path_stalled(&self) -> bool {
        self.state.path_health.is_stalled()
    }
    fn send_timeout_is_congestion(&self) -> bool {
        true
    }

    async fn send_packet(&self, data: &[u8]) -> io::Result<()> {
        self.send_to_address(&self.addr, data, None).await
    }

    async fn recv_packet(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut receive = self.receive.lock().await;
        loop {
            let msg = receive.rx.recv().await.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    crate::proxy::NodeFailure(
                        self.state
                            .conn
                            .close_reason()
                            .map(anyhow::Error::new)
                            .unwrap_or_else(|| anyhow::anyhow!("hysteria2 connection closed")),
                    ),
                )
            })?;
            let Some(peer) = msg.peer(self.target_domain(), self.target) else {
                continue;
            };
            let complete = receive.defrag.feed(
                msg.packet_id,
                msg.frag_id,
                msg.frag_total,
                Some(peer),
                msg.into_payload(),
            );
            if let Some((data, peer)) = complete {
                let len = data.copy_to(buf).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "hysteria2 packet exceeds buffer",
                    )
                })?;
                return Ok((len, peer));
            }
        }
    }
}

impl Hy2UdpTransport {
    pub fn server_addr(&self) -> SocketAddr {
        self.state.conn.remote_address()
    }

    fn target_domain(&self) -> Option<&str> {
        self.target_domain_len.map(|len| &self.addr[..len])
    }

    pub async fn send_to(
        &self,
        target: SocketAddr,
        target_domain: Option<&str>,
        data: &[u8],
        admitted: Option<&AtomicBool>,
    ) -> io::Result<()> {
        if data.len() > MAX_UDP_SIZE {
            return Err(crate::proxy::PacketRejection::InvalidSize.into());
        }
        if target == self.target && target_domain == self.target_domain() {
            return self.send_to_address(&self.addr, data, admitted).await;
        }
        let packets = self.encode_non_default_target(target, target_domain, data)?;
        self.state.touch();
        self.send_datagrams(packets, admitted).await
    }

    fn next_packet_id(&self) -> u16 {
        self.packet_id
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1)
    }

    /// Format and encode a non-default target in a synchronous frame so neither
    /// the numeric nor the 2 KiB domain buffer enters the `send_to` future.
    pub(super) fn encode_non_default_target(
        &self,
        target: SocketAddr,
        target_domain: Option<&str>,
        data: &[u8],
    ) -> io::Result<PreparedPackets> {
        honk_proto_hysteria2::encode_non_default_target(
            self.session_id,
            self.next_packet_id(),
            self.max_datagram,
            target,
            target_domain,
            data,
        )
    }

    async fn send_to_address(
        &self,
        addr: &str,
        data: &[u8],
        admitted: Option<&AtomicBool>,
    ) -> io::Result<()> {
        if data.len() > MAX_UDP_SIZE {
            return Err(crate::proxy::PacketRejection::InvalidSize.into());
        }
        self.state.touch();
        let packet_id = self.next_packet_id();
        let packets =
            wire::plan_udp_message(self.session_id, packet_id, addr, data, self.max_datagram)
                .map_err(io::Error::other)?;
        self.send_datagrams(packets.map(Bytes::from), admitted)
            .await
    }

    async fn send_datagrams(
        &self,
        packets: impl Iterator<Item = Bytes>,
        admitted: Option<&AtomicBool>,
    ) -> io::Result<()> {
        for packet in packets {
            self.state
                .conn
                .send_datagram_wait(packet)
                .await
                .map_err(io::Error::other)
                .map_err(crate::proxy::quic_carrier_io_error)?;
            if let Some(admitted) = admitted {
                admitted.store(true, Ordering::Release);
            }
        }
        let captured = self.request_observer.lock().take();
        if let Some(observer) = crate::runtime::flow_observation::current().or(captured) {
            observer.milestone_once(crate::runtime::flow_observation::Milestone::TargetRequestSent);
        }
        Ok(())
    }
}
