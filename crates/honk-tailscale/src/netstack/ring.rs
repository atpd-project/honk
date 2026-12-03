//! Bounded send ring with SACK scoreboard and out-of-order receive reassembly.

use std::collections::{BTreeMap, VecDeque};

use bytes::Bytes;

use super::wire::{seq_ge, seq_gt, seq_le, seq_lt};

#[derive(Debug, Clone)]
pub struct SentSegment {
    pub seq: u32,
    pub data: Bytes,
    pub last_tx_ms: u64,
    pub sacked: bool,
    pub lost: bool,
    pub tx_count: u16,
}

#[derive(Debug, Default)]
pub struct AckOutcome {
    pub newly_acked: usize,
    pub rtt_sample_ms: Option<u64>,
    pub loss_detected: bool,
}

/// Outgoing TCP send buffer tracking unacked segments, SACK flags, and pending bytes.
pub struct SendRing {
    pub una: u32,
    pub nxt: u32,
    unsent: VecDeque<u8>,
    sent: VecDeque<SentSegment>,
    pub max_buf: usize,
}

impl SendRing {
    pub fn new(iss: u32, max_buf: usize) -> Self {
        let initial_una = iss.wrapping_add(1);
        Self {
            una: initial_una,
            nxt: initial_una,
            unsent: VecDeque::new(),
            sent: VecDeque::new(),
            max_buf,
        }
    }

    pub fn push_data(&mut self, data: &[u8]) -> usize {
        let space = self
            .max_buf
            .saturating_sub(self.unsent.len() + self.in_flight_bytes());
        let take = space.min(data.len());
        self.unsent.extend(&data[..take]);
        take
    }

    pub fn available_space(&self) -> usize {
        self.max_buf
            .saturating_sub(self.unsent.len() + self.in_flight_bytes())
    }

    pub fn in_flight_bytes(&self) -> usize {
        self.nxt.wrapping_sub(self.una) as usize
    }

    pub fn unsent_len(&self) -> usize {
        self.unsent.len()
    }

    pub fn is_drained(&self) -> bool {
        self.unsent.is_empty() && self.sent.is_empty()
    }

    /// Take the next unsent chunk up to `max_len`, recording it in `sent`.
    pub fn take_new_segment(&mut self, max_len: usize, now_ms: u64) -> Option<(u32, Bytes)> {
        if self.unsent.is_empty() || max_len == 0 {
            return None;
        }
        let take = self.unsent.len().min(max_len);
        let mut buf = Vec::with_capacity(take);
        for _ in 0..take {
            if let Some(b) = self.unsent.pop_front() {
                buf.push(b);
            }
        }
        let seq = self.nxt;
        self.nxt = self.nxt.wrapping_add(buf.len() as u32);
        let data = Bytes::from(buf);
        self.sent.push_back(SentSegment {
            seq,
            data: data.clone(),
            last_tx_ms: now_ms,
            sacked: false,
            lost: false,
            tx_count: 1,
        });
        Some((seq, data))
    }

    /// Forget SACK state after an RTO (RFC 6675 §5.1): the peer may renege, and a
    /// fully SACKed flight would otherwise leave nothing to retransmit.
    pub fn on_rto(&mut self) {
        for seg in &mut self.sent {
            seg.sacked = false;
        }
    }

    /// Take the first lost or RTO-expired unacknowledged segment for retransmission.
    pub fn next_retransmit(&mut self, now_ms: u64, rto_ms: u64) -> Option<(u32, Bytes)> {
        for seg in &mut self.sent {
            if seg.sacked {
                continue;
            }
            if seg.lost || now_ms.saturating_sub(seg.last_tx_ms) >= rto_ms {
                seg.lost = false;
                seg.last_tx_ms = now_ms;
                seg.tx_count = seg.tx_count.saturating_add(1);
                return Some((seg.seq, seg.data.clone()));
            }
        }
        None
    }

    /// Process incoming `ack` and SACK blocks, freeing acknowledged bytes and marking lost segments.
    pub fn on_ack(
        &mut self,
        ack: u32,
        sack_blocks: &[(u32, u32)],
        now_ms: u64,
        rack_reo_wnd_ms: u64,
    ) -> AckOutcome {
        let mut outcome = AckOutcome::default();
        if seq_gt(ack, self.una) && seq_le(ack, self.nxt) {
            let adv = ack.wrapping_sub(self.una) as usize;
            outcome.newly_acked = adv;
            self.una = ack;
            while let Some(front) = self.sent.front_mut() {
                let end = front.seq.wrapping_add(front.data.len() as u32);
                if seq_le(end, ack) {
                    if front.tx_count == 1 {
                        let sample = now_ms.saturating_sub(front.last_tx_ms).max(1);
                        outcome.rtt_sample_ms = Some(
                            outcome
                                .rtt_sample_ms
                                .map_or(sample, |prev| prev.min(sample)),
                        );
                    }
                    self.sent.pop_front();
                } else if seq_lt(front.seq, ack) {
                    let cut = ack.wrapping_sub(front.seq) as usize;
                    front.data = front.data.slice(cut..);
                    front.seq = ack;
                    break;
                } else {
                    break;
                }
            }
        }

        let mut highest_sacked: Option<u32> = None;
        let mut highest_sacked_tx_ms = 0u64;
        if !sack_blocks.is_empty() {
            for seg in &mut self.sent {
                let seg_end = seg.seq.wrapping_add(seg.data.len() as u32);
                for &(left, right) in sack_blocks {
                    if seq_ge(seg.seq, left) && seq_le(seg_end, right) {
                        seg.sacked = true;
                        seg.lost = false;
                        if highest_sacked.is_none_or(|hs| seq_gt(seg_end, hs)) {
                            highest_sacked = Some(seg_end);
                            highest_sacked_tx_ms = seg.last_tx_ms;
                        }
                    }
                }
            }
        }

        if let Some(hs) = highest_sacked {
            let mut sacked_ahead = 0usize;
            for seg in self.sent.iter_mut().rev() {
                let seg_end = seg.seq.wrapping_add(seg.data.len() as u32);
                if seg.sacked {
                    sacked_ahead += 1;
                } else if seq_lt(seg_end, hs)
                    && (sacked_ahead >= 3
                        || highest_sacked_tx_ms.saturating_sub(seg.last_tx_ms) >= rack_reo_wnd_ms)
                    && !seg.lost
                {
                    seg.lost = true;
                    outcome.loss_detected = true;
                }
            }
        }
        outcome
    }

    pub fn has_pending_retransmit(&self, now_ms: u64, rto_ms: u64) -> bool {
        self.sent
            .iter()
            .any(|seg| !seg.sacked && (seg.lost || now_ms.saturating_sub(seg.last_tx_ms) >= rto_ms))
    }
}

#[derive(Debug, Default)]
pub struct RecvOutcome {
    pub new_in_order: bool,
    pub ack_needed: bool,
    pub fin_reached: bool,
}

/// Bounded receive reassembly ring generating SACK blocks and advertising flow window.
pub struct RecvRing {
    pub rcv_nxt: u32,
    max_buf: usize,
    ready: VecDeque<u8>,
    ooo: BTreeMap<u32, Bytes>,
    ooo_bytes: usize,
    fin_seq: Option<u32>,
}

/// Bounds per-connection reassembly work against a peer sending many tiny out-of-order segments.
const MAX_OOO_SEGMENTS: usize = 64;

impl RecvRing {
    pub fn new(irs: u32, max_buf: usize) -> Self {
        Self {
            rcv_nxt: irs.wrapping_add(1),
            max_buf,
            ready: VecDeque::new(),
            ooo: BTreeMap::new(),
            ooo_bytes: 0,
            fin_seq: None,
        }
    }

    pub fn advertised_window(&self) -> usize {
        self.max_buf
            .saturating_sub(self.ready.len() + self.ooo_bytes)
    }

    pub fn readable_len(&self) -> usize {
        self.ready.len()
    }

    pub fn drain_ready(&mut self, dst: &mut [u8]) -> usize {
        let take = dst.len().min(self.ready.len());
        for slot in &mut dst[..take] {
            *slot = self.ready.pop_front().unwrap();
        }
        take
    }

    pub fn is_eof(&self) -> bool {
        self.fin_seq.is_some_and(|fin| seq_ge(self.rcv_nxt, fin)) && self.ready.is_empty()
    }

    /// Insert an inbound TCP segment payload (and optional `FIN`), updating `rcv_nxt`.
    pub fn insert_segment(
        &mut self,
        mut seq: u32,
        mut payload: &[u8],
        is_fin: bool,
    ) -> RecvOutcome {
        let mut outcome = RecvOutcome::default();
        if is_fin {
            outcome.ack_needed = true;
            let fin_pos = seq.wrapping_add(payload.len() as u32);
            let ahead = fin_pos.wrapping_sub(self.rcv_nxt) as usize;
            if self.fin_seq.is_none()
                && seq_ge(fin_pos, self.rcv_nxt)
                && ahead <= self.advertised_window()
            {
                self.fin_seq = Some(fin_pos);
            }
        }

        if seq_lt(seq, self.rcv_nxt) {
            let skip = self.rcv_nxt.wrapping_sub(seq) as usize;
            if skip >= payload.len() {
                // Re-ACK duplicates: the peer retransmits because our ACK was lost.
                outcome.ack_needed = true;
                if self.fin_seq == Some(self.rcv_nxt) {
                    self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
                    outcome.fin_reached = true;
                    outcome.ack_needed = true;
                }
                return outcome;
            }
            payload = &payload[skip..];
            seq = self.rcv_nxt;
        }

        let win = self.advertised_window();
        let offset = seq.wrapping_sub(self.rcv_nxt) as usize;
        if offset >= win && !payload.is_empty() {
            outcome.ack_needed = true;
            return outcome;
        }
        let max_accept = win.saturating_sub(offset);
        if payload.len() > max_accept {
            payload = &payload[..max_accept];
        }

        if !payload.is_empty() {
            outcome.ack_needed = true;
            if seq == self.rcv_nxt {
                self.ready.extend(payload);
                self.rcv_nxt = self.rcv_nxt.wrapping_add(payload.len() as u32);
                outcome.new_in_order = true;
                self.drain_contiguous_ooo();
            } else if self.ooo.len() < MAX_OOO_SEGMENTS || self.ooo.contains_key(&seq) {
                self.ooo_bytes += payload.len();
                if let Some(old) = self.ooo.insert(seq, Bytes::copy_from_slice(payload)) {
                    self.ooo_bytes -= old.len();
                }
            }
        }

        if let Some(fin) = self.fin_seq
            && fin == self.rcv_nxt
        {
            self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
            outcome.fin_reached = true;
            outcome.ack_needed = true;
        }
        outcome
    }

    fn drain_contiguous_ooo(&mut self) {
        loop {
            let next_key = self.ooo.keys().copied().find(|&k| seq_le(k, self.rcv_nxt));
            let Some(k) = next_key else {
                break;
            };
            let chunk = self.ooo.remove(&k).unwrap();
            self.ooo_bytes -= chunk.len();
            let skip = self.rcv_nxt.wrapping_sub(k) as usize;
            if skip < chunk.len() {
                let tail = &chunk[skip..];
                self.ready.extend(tail);
                self.rcv_nxt = self.rcv_nxt.wrapping_add(tail.len() as u32);
            }
        }
    }

    /// Return up to 3 coalesced SACK `(left, right)` blocks for out-of-order segments.
    pub fn sack_blocks(&self) -> Vec<(u32, u32)> {
        let mut sorted: Vec<(u32, u32)> = self
            .ooo
            .iter()
            .filter(|&(&s, _)| seq_gt(s, self.rcv_nxt))
            .map(|(&s, b)| (s, s.wrapping_add(b.len() as u32)))
            .collect();
        sorted.sort_by(|a, b| {
            if a.0 == b.0 {
                std::cmp::Ordering::Equal
            } else if seq_lt(a.0, b.0) {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Greater
            }
        });
        let mut merged: Vec<(u32, u32)> = Vec::new();
        for (l, r) in sorted {
            if let Some(last) = merged.last_mut()
                && seq_le(l, last.1)
            {
                if seq_gt(r, last.1) {
                    last.1 = r;
                }
                continue;
            }
            merged.push((l, r));
        }
        merged.reverse();
        merged.truncate(3);
        merged
    }
}
