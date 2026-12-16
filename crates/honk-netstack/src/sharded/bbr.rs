//! BBR congestion control and pacing state machine.

use std::collections::VecDeque;
use std::time::Duration;

const BBR_HIGH_GAIN: f64 = 2.885;
const BBR_DRAIN_GAIN: f64 = 1.0 / 2.885;
const BBR_PROBE_BW_GAINS: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
const MIN_RTT_WIN_MS: u64 = 10_000;
const PROBE_RTT_DURATION_MS: u64 = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BbrPhase {
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}

/// Linux/sing-tun-inspired BBR congestion & pacing controller.
#[derive(Debug, Clone)]
pub struct BbrState {
    pub phase: BbrPhase,
    pub btl_bw_bps: f64,
    pub min_rtt_ms: u64,
    min_rtt_stamp_ms: u64,
    probe_rtt_done_ms: Option<u64>,
    bw_window: VecDeque<f64>,
    full_bw: f64,
    full_bw_count: u8,
    cycle_idx: usize,
    cycle_stamp_ms: u64,
    pub pacing_gain: f64,
    pub cwnd_gain: f64,
    pub cwnd_bytes: usize,
    mss: usize,
    next_send_at_ms: f64,
}

impl BbrState {
    pub fn new(mss: usize, now_ms: u64) -> Self {
        let init_cwnd = (10 * mss).max(4096);
        Self {
            phase: BbrPhase::Startup,
            btl_bw_bps: (init_cwnd as f64) / 0.02,
            min_rtt_ms: 0,
            min_rtt_stamp_ms: now_ms,
            probe_rtt_done_ms: None,
            bw_window: VecDeque::from([(init_cwnd as f64) / 0.02]),
            full_bw: 0.0,
            full_bw_count: 0,
            cycle_idx: 0,
            cycle_stamp_ms: now_ms,
            pacing_gain: BBR_HIGH_GAIN,
            cwnd_gain: 2.0,
            cwnd_bytes: init_cwnd,
            mss,
            next_send_at_ms: now_ms as f64,
        }
    }

    /// Update bandwidth/RTT estimates on newly acknowledged bytes and advance BBR phase.
    pub fn on_ack(
        &mut self,
        newly_acked: usize,
        rtt_ms: Option<u64>,
        inflight: usize,
        now_ms: u64,
    ) {
        if let Some(rtt) = rtt_ms {
            let rtt = rtt.max(1);
            if self.min_rtt_ms == 0
                || rtt < self.min_rtt_ms
                || now_ms.saturating_sub(self.min_rtt_stamp_ms) > MIN_RTT_WIN_MS
            {
                self.min_rtt_ms = rtt;
                self.min_rtt_stamp_ms = now_ms;
            }
            if newly_acked > 0 {
                let sample_bw = (newly_acked as f64) / (rtt as f64 / 1000.0);
                self.bw_window.push_back(sample_bw);
                if self.bw_window.len() > 10 {
                    self.bw_window.pop_front();
                }
                self.btl_bw_bps = self
                    .bw_window
                    .iter()
                    .copied()
                    .fold(sample_bw, f64::max)
                    .max((self.mss as f64) * 4.0);
            }
        }

        let eff_rtt = if self.min_rtt_ms == 0 {
            20
        } else {
            self.min_rtt_ms
        };
        let bdp = self.btl_bw_bps * (eff_rtt as f64 / 1000.0);

        match self.phase {
            BbrPhase::Startup => {
                if self.btl_bw_bps >= self.full_bw * 1.25 {
                    self.full_bw = self.btl_bw_bps;
                    self.full_bw_count = 0;
                } else if newly_acked > 0 {
                    self.full_bw_count = self.full_bw_count.saturating_add(1);
                    if self.full_bw_count >= 3 {
                        self.phase = BbrPhase::Drain;
                        self.pacing_gain = BBR_DRAIN_GAIN;
                        self.cwnd_gain = 2.0;
                    }
                }
            }
            BbrPhase::Drain => {
                if (inflight as f64) <= bdp {
                    self.phase = BbrPhase::ProbeBw;
                    self.cycle_idx = 0;
                    self.cycle_stamp_ms = now_ms;
                    self.pacing_gain = BBR_PROBE_BW_GAINS[0];
                    self.cwnd_gain = 2.0;
                }
            }
            BbrPhase::ProbeBw => {
                if now_ms.saturating_sub(self.cycle_stamp_ms) >= eff_rtt {
                    self.cycle_idx = (self.cycle_idx + 1) % BBR_PROBE_BW_GAINS.len();
                    self.cycle_stamp_ms = now_ms;
                    self.pacing_gain = BBR_PROBE_BW_GAINS[self.cycle_idx];
                }
                if now_ms.saturating_sub(self.min_rtt_stamp_ms) > MIN_RTT_WIN_MS {
                    self.phase = BbrPhase::ProbeRtt;
                    self.pacing_gain = 1.0;
                    self.probe_rtt_done_ms = Some(now_ms + PROBE_RTT_DURATION_MS);
                }
            }
            BbrPhase::ProbeRtt => {
                if let Some(done) = self.probe_rtt_done_ms
                    && now_ms >= done
                {
                    self.min_rtt_stamp_ms = now_ms;
                    self.phase = BbrPhase::ProbeBw;
                    self.pacing_gain = BBR_PROBE_BW_GAINS[self.cycle_idx];
                    self.cwnd_gain = 2.0;
                }
            }
        }

        self.cwnd_bytes = if self.phase == BbrPhase::ProbeRtt {
            4 * self.mss
        } else {
            ((bdp * self.cwnd_gain) as usize).max(4 * self.mss)
        };
    }

    pub fn pacing_rate_bps(&self) -> f64 {
        (self.btl_bw_bps * self.pacing_gain).max((self.mss as f64) * 8.0)
    }

    /// Check whether a packet of `bytes` may be sent at `now_ms`, advancing the pacer credit.
    pub fn check_and_consume_pacing(&mut self, bytes: usize, now_ms: u64) -> Option<u64> {
        let now = now_ms as f64;
        if now < self.next_send_at_ms {
            return Some(self.next_send_at_ms.ceil() as u64);
        }
        let interval_ms = (bytes as f64 / self.pacing_rate_bps()) * 1000.0;
        // Fractional credit with one tick of burst: rounding each send up to a
        // whole millisecond would cap a flow at one segment per millisecond.
        self.next_send_at_ms = self.next_send_at_ms.max(now - 1.0) + interval_ms.min(50.0);
        None
    }

    pub fn rto(&self) -> Duration {
        let eff_rtt = if self.min_rtt_ms == 0 {
            20
        } else {
            self.min_rtt_ms
        };
        Duration::from_millis((eff_rtt * 3).clamp(40, 1000))
    }
}
