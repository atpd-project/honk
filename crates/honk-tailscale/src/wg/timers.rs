//! Per-peer WireGuard tunnel (`WgPeerTunn`) and whitepaper handshake/keepalive/rekey timers.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use bytes::Bytes;
use rand::RngExt as _;
use x25519_dalek::{PublicKey, StaticSecret};

use super::WireGuardError;
use super::noise::{Handshake, IndexTable};
use super::packet::{WG_DATA_HEADER_LEN, WgPacketKind, parse_packet};
use super::session::{REJECT_AFTER_MESSAGES, Session};

const N_SESSIONS: usize = 2;
const MAX_QUEUE_DEPTH: usize = 256;

const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
const REKEY_ATTEMPT_TIME: Duration = Duration::from_secs(90);
const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
const COOKIE_EXPIRATION_TIME: Duration = Duration::from_secs(120);
const MAX_JITTER: Duration = Duration::from_millis(333);
const REKEY_AFTER_MESSAGES: u64 = REJECT_AFTER_MESSAGES - (1 << 16);

#[derive(Debug)]
pub enum TunnResult {
    Done,
    Err(WireGuardError),
    WriteToNetwork(Bytes),
    WriteToTunnel(Bytes),
}

#[derive(Clone, Copy)]
enum TimerName {
    Current = 0,
    SessionEstablished = 1,
    LastHandshakeStarted = 2,
    LastPacketReceived = 3,
    LastPacketSent = 4,
    LastDataPacketReceived = 5,
    LastDataPacketSent = 6,
    CookieReceived = 7,
    PersistentKeepalive = 8,
}

const TIMER_COUNT: usize = 9;

struct Timers {
    is_initiator: bool,
    time_started: Instant,
    timers: [Duration; TIMER_COUNT],
    session_timers: [Duration; N_SESSIONS],
    want_keepalive: Option<Duration>,
    want_handshake: Option<Duration>,
    persistent_keepalive: Option<Duration>,
    persistent_keepalive_due: bool,
    rekey_timeout: Duration,
    new_handshake_timeout: Duration,
}

impl Timers {
    fn new(persistent_keepalive: Option<u16>) -> Self {
        let persistent_keepalive = persistent_keepalive
            .filter(|&s| s > 0)
            .map(|s| Duration::from_secs(u64::from(s)));
        Self {
            is_initiator: false,
            time_started: Instant::now(),
            timers: [Duration::ZERO; TIMER_COUNT],
            session_timers: [Duration::ZERO; N_SESSIONS],
            want_keepalive: None,
            want_handshake: None,
            persistent_keepalive,
            persistent_keepalive_due: persistent_keepalive.is_some(),
            rekey_timeout: REKEY_TIMEOUT,
            new_handshake_timeout: KEEPALIVE_TIMEOUT + REKEY_TIMEOUT,
        }
    }

    fn now(&self) -> Duration {
        Instant::now()
            .saturating_duration_since(self.time_started)
            .max(self.timers[TimerName::Current as usize])
    }

    fn clear(&mut self) {
        let now = self.now();
        self.timers.fill(now);
        self.want_handshake = None;
        self.want_keepalive = None;
        self.persistent_keepalive_due = self.persistent_keepalive.is_some();
        self.rekey_timeout = REKEY_TIMEOUT;
        self.new_handshake_timeout = KEEPALIVE_TIMEOUT + REKEY_TIMEOUT;
    }

    fn tick(&mut self, name: TimerName) {
        let time = self.timers[TimerName::Current as usize];
        match name {
            TimerName::LastPacketReceived => {
                self.want_handshake = None;
                self.persistent_keepalive_due = false;
                self.timers[TimerName::PersistentKeepalive as usize] = time;
            }
            TimerName::LastDataPacketReceived if self.want_keepalive.is_none() => {
                self.want_keepalive = Some(time);
            }
            TimerName::LastPacketSent => {
                self.want_keepalive = None;
                self.persistent_keepalive_due = false;
                self.timers[TimerName::PersistentKeepalive as usize] = time;
            }
            TimerName::LastDataPacketSent if self.want_handshake.is_none() => {
                let jitter = Duration::from_millis(
                    rand::rng().random_range(0..=MAX_JITTER.as_millis() as u64),
                );
                self.new_handshake_timeout = KEEPALIVE_TIMEOUT + REKEY_TIMEOUT + jitter;
                self.want_handshake = Some(time);
            }
            _ => {}
        }
        self.timers[name as usize] = time;
    }

    fn tick_session_established(&mut self, is_initiator: bool, slot: usize) {
        self.tick(TimerName::SessionEstablished);
        self.session_timers[slot % N_SESSIONS] = self.timers[TimerName::Current as usize];
        self.is_initiator = is_initiator;
    }
}

pub struct WgPeerTunn {
    handshake: Handshake,
    index_table: IndexTable,
    sessions: [Option<Session>; N_SESSIONS],
    current: usize,
    session_counter: usize,
    packet_queue: VecDeque<Bytes>,
    timers: Timers,
}

impl Drop for WgPeerTunn {
    fn drop(&mut self) {
        self.handshake.reset();
        for s in self.sessions.iter_mut().flatten() {
            self.index_table.release(s.receiving_index);
        }
    }
}

impl WgPeerTunn {
    pub fn new(
        static_private: StaticSecret,
        peer_static_public: PublicKey,
        preshared_key: Option<[u8; 32]>,
        persistent_keepalive: Option<u16>,
        index_table: IndexTable,
        hybrid: bool,
    ) -> Self {
        let static_public = PublicKey::from(&static_private);
        Self {
            handshake: Handshake::new(
                static_private,
                static_public,
                peer_static_public,
                index_table.clone(),
                preshared_key,
                hybrid,
            ),
            index_table,
            sessions: [None, None],
            current: 0,
            session_counter: 0,
            packet_queue: VecDeque::new(),
            timers: Timers::new(persistent_keepalive),
        }
    }

    pub fn from_raw_keys(
        local_private: [u8; 32],
        peer_public: [u8; 32],
        preshared_key: Option<[u8; 32]>,
        persistent_keepalive: Option<u16>,
        hybrid: bool,
    ) -> Self {
        Self::new(
            StaticSecret::from(local_private),
            PublicKey::from(peer_public),
            preshared_key,
            persistent_keepalive,
            IndexTable::from_os_rng(),
            hybrid,
        )
    }

    pub fn set_hybrid(&mut self, hybrid: bool) {
        self.handshake.set_hybrid(hybrid);
    }

    pub fn set_static_private(&mut self, static_private: StaticSecret) {
        let static_public = PublicKey::from(&static_private);
        self.handshake
            .set_static_private(static_private, static_public);
        self.clear_sessions();
    }

    fn clear_sessions(&mut self) {
        for slot in &mut self.sessions {
            if let Some(s) = slot.take() {
                self.index_table.release(s.receiving_index);
            }
        }
    }

    fn clear_all(&mut self) {
        self.clear_sessions();
        self.packet_queue.clear();
        self.timers.clear();
    }

    fn next_session_slot(&mut self) -> usize {
        let slot = self.session_counter % N_SESSIONS;
        self.session_counter = self.session_counter.wrapping_add(1);
        slot
    }

    fn put_session(&mut self, slot: usize, session: Session) {
        let idx = slot % N_SESSIONS;
        if let Some(old) = self.sessions[idx].take() {
            self.index_table.release(old.receiving_index);
        }
        self.sessions[idx] = Some(session);
    }

    fn set_current_session(&mut self, new_slot: usize) {
        let cur = self.current % N_SESSIONS;
        let next = new_slot % N_SESSIONS;
        if cur == next {
            return;
        }
        if self.sessions[cur].is_none()
            || self.timers.session_timers[next] >= self.timers.session_timers[cur]
        {
            self.current = next;
        }
    }

    pub fn handle_outgoing_packet(&mut self, packet: Bytes) -> Option<Bytes> {
        let mut rekey_needed = false;
        let out = if let Some(session) = &self.sessions[self.current % N_SESSIONS] {
            if session.current_tx_counter() >= REKEY_AFTER_MESSAGES {
                rekey_needed = true;
            }
            match session.format_packet_data(&packet) {
                Ok(wire) => {
                    self.timers.tick(TimerName::LastPacketSent);
                    if !packet.is_empty() {
                        self.timers.tick(TimerName::LastDataPacketSent);
                    }
                    Some(wire)
                }
                Err(_) => None,
            }
        } else {
            None
        };

        if let Some(wire) = out {
            if rekey_needed && !self.handshake.is_in_progress() {
                // Opportunistically kick off a fresh handshake via timer path on next tick.
                self.timers.want_handshake = Some(Duration::ZERO);
            }
            return Some(wire);
        }

        if self.packet_queue.len() < MAX_QUEUE_DEPTH {
            self.packet_queue.push_back(packet);
        }
        self.format_handshake_initiation(false)
    }

    pub fn drain_queued_packets(&mut self) -> Vec<Bytes> {
        let mut out = Vec::new();
        while let Some(pkt) = self.packet_queue.pop_front() {
            if let Some(wire) = self.handle_outgoing_packet(pkt) {
                out.push(wire);
            } else {
                break;
            }
        }
        out
    }

    pub fn format_handshake_initiation(&mut self, is_retry: bool) -> Option<Bytes> {
        if self.handshake.is_in_progress() && !is_retry {
            return None;
        }
        if self.handshake.is_expired() {
            self.timers.clear();
        }
        let starting_new = !self.handshake.is_in_progress();
        let pkt = self.handshake.format_handshake_initiation(is_retry);
        if starting_new {
            self.timers.tick(TimerName::LastHandshakeStarted);
        }
        self.timers.tick(TimerName::LastPacketSent);
        let jitter =
            Duration::from_millis(rand::rng().random_range(0..=MAX_JITTER.as_millis() as u64));
        self.timers.rekey_timeout = REKEY_TIMEOUT + jitter;
        Some(pkt)
    }

    pub fn handle_incoming_packet(&mut self, pkt: &[u8]) -> TunnResult {
        match parse_packet(pkt) {
            Some(WgPacketKind::Init(msg)) => {
                let (resp, session) = match self.handshake.receive_handshake_initialization(msg) {
                    Ok(res) => res,
                    Err(e) => return TunnResult::Err(e),
                };
                let slot = self.next_session_slot();
                self.put_session(slot, session);
                self.timers.tick(TimerName::LastPacketReceived);
                self.timers.tick(TimerName::LastPacketSent);
                self.timers.tick_session_established(false, slot);
                TunnResult::WriteToNetwork(resp)
            }
            Some(WgPacketKind::Resp(msg)) => {
                let session = match self.handshake.receive_handshake_response(msg) {
                    Ok(s) => s,
                    Err(e) => return TunnResult::Err(e),
                };
                let Ok(keepalive) = session.format_packet_data(&[]) else {
                    return TunnResult::Err(WireGuardError::ConnectionExpired);
                };
                let slot = self.next_session_slot();
                self.put_session(slot, session);
                self.timers.tick(TimerName::LastPacketReceived);
                self.timers.tick_session_established(true, slot);
                self.set_current_session(slot);
                TunnResult::WriteToNetwork(keepalive)
            }
            Some(WgPacketKind::CookieReply(msg)) => {
                if let Err(e) = self.handshake.receive_cookie_reply(msg) {
                    return TunnResult::Err(e);
                }
                self.timers.tick(TimerName::CookieReceived);
                TunnResult::Done
            }
            Some(WgPacketKind::Data(msg)) => {
                let Ok(idx_bytes) = msg[4..8].try_into() else {
                    return TunnResult::Err(WireGuardError::InvalidPacket);
                };
                if msg.len() < WG_DATA_HEADER_LEN {
                    return TunnResult::Err(WireGuardError::InvalidPacket);
                }
                let r_idx = u32::from_le_bytes(idx_bytes);
                let found = self
                    .sessions
                    .iter()
                    .enumerate()
                    .filter_map(|(i, s)| s.as_ref().map(|s| (i, s)))
                    .find(|(_, s)| s.receiving_index == r_idx);
                let Some((slot, session)) = found else {
                    return TunnResult::Err(WireGuardError::NoCurrentSession);
                };
                let plain = match session.receive_packet_data(msg) {
                    Ok(p) => p,
                    Err(e) => return TunnResult::Err(e),
                };
                self.set_current_session(slot);
                self.timers.tick(TimerName::LastPacketReceived);
                if !plain.is_empty() {
                    self.timers.tick(TimerName::LastDataPacketReceived);
                }
                TunnResult::WriteToTunnel(plain)
            }
            None => TunnResult::Err(WireGuardError::InvalidPacket),
        }
    }

    pub fn update_timers(&mut self) -> Result<Option<Bytes>, WireGuardError> {
        let now = self.timers.now();
        self.timers.timers[TimerName::Current as usize] = now;

        for (i, t) in self.timers.session_timers.iter_mut().enumerate() {
            if now.saturating_sub(*t) > REJECT_AFTER_TIME {
                if let Some(old) = self.sessions[i].take() {
                    self.index_table.release(old.receiving_index);
                }
                *t = now;
            }
        }

        if self.handshake.is_expired() {
            return Err(WireGuardError::ConnectionExpired);
        }

        let cookie_received = self.timers.timers[TimerName::CookieReceived as usize];
        if self.handshake.has_cookie()
            && now.saturating_sub(cookie_received) >= COOKIE_EXPIRATION_TIME
        {
            self.handshake.clear_cookie();
        }

        let session_established = self.timers.timers[TimerName::SessionEstablished as usize];
        if now.saturating_sub(session_established) >= REJECT_AFTER_TIME * 3 {
            self.handshake.set_expired();
            self.clear_all();
            return Err(WireGuardError::ConnectionExpired);
        }

        let handshake_started = self.timers.timers[TimerName::LastHandshakeStarted as usize];
        let data_rx = self.timers.timers[TimerName::LastDataPacketReceived as usize];
        let data_tx = self.timers.timers[TimerName::LastDataPacketSent as usize];

        let mut want_handshake = false;
        let mut is_retry = false;
        let mut want_keepalive = false;

        if let Some(time_init_sent) = self.handshake.timer() {
            if now.saturating_sub(handshake_started) >= REKEY_ATTEMPT_TIME {
                self.handshake.set_expired();
                self.clear_all();
                return Err(WireGuardError::ConnectionExpired);
            }
            if time_init_sent.elapsed() >= self.timers.rekey_timeout {
                want_handshake = true;
                is_retry = true;
            }
        } else {
            if self.timers.is_initiator {
                if session_established < data_tx
                    && now.saturating_sub(session_established) >= REKEY_AFTER_TIME
                {
                    want_handshake = true;
                }
                if session_established < data_rx
                    && now.saturating_sub(session_established)
                        >= REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT
                {
                    want_handshake = true;
                }
            }

            if let Some(since) = self.timers.want_handshake
                && now.saturating_sub(since) >= self.timers.new_handshake_timeout
            {
                want_handshake = true;
                self.timers.want_handshake = None;
            }

            if !want_handshake {
                if let Some(since) = self.timers.want_keepalive
                    && now.saturating_sub(since) >= KEEPALIVE_TIMEOUT
                {
                    want_keepalive = true;
                    self.timers.want_keepalive = None;
                }

                if let Some(pk) = self.timers.persistent_keepalive {
                    let last_pk = self.timers.timers[TimerName::PersistentKeepalive as usize];
                    if self.timers.persistent_keepalive_due || now.saturating_sub(last_pk) >= pk {
                        want_keepalive = true;
                        self.timers.persistent_keepalive_due = false;
                        self.timers.timers[TimerName::PersistentKeepalive as usize] = now;
                    }
                }
            }
        }

        if want_handshake {
            return Ok(self.format_handshake_initiation(is_retry));
        }
        if want_keepalive
            && let Some(session) = &self.sessions[self.current % N_SESSIONS]
            && let Ok(wire) = session.format_packet_data(&[])
        {
            self.timers.tick(TimerName::LastPacketSent);
            return Ok(Some(wire));
        }

        Ok(None)
    }
}
