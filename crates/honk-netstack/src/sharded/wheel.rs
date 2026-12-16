//! 2-level 1ms hierarchical timer wheel using index-based safe Rust storage.

const L0_SIZE: usize = 128;
const L1_SIZE: usize = 64;
const L0_SHIFT: u32 = 7;

/// Opaque generation-tagged handle to a scheduled timer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimerId {
    idx: usize,
    generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimerKind {
    SynRetransmit,
    Retransmit,
    ZeroWindowPersist,
    Pacing,
    TimeWait,
    OrphanGrace,
}

#[derive(Debug, Clone)]
struct TimerEntry {
    generation: u64,
    deadline_ms: u64,
    conn_key: u64,
    kind: TimerKind,
}

/// Safe-Rust 2-level 1ms timer wheel (128 × 64 = 8192ms window + overflow).
pub struct TimerWheel {
    cursor_ms: u64,
    next_gen: u64,
    active_count: usize,
    entries: Vec<Option<TimerEntry>>,
    free_list: Vec<usize>,
    l0: Vec<Vec<(usize, u64)>>,
    l1: Vec<Vec<(usize, u64)>>,
    overflow: Vec<(usize, u64)>,
}

impl TimerWheel {
    /// Create a timer wheel anchored at `start_ms`.
    pub fn new(start_ms: u64) -> Self {
        Self {
            cursor_ms: start_ms,
            next_gen: 1,
            active_count: 0,
            entries: Vec::new(),
            free_list: Vec::new(),
            l0: vec![Vec::new(); L0_SIZE],
            l1: vec![Vec::new(); L1_SIZE],
            overflow: Vec::new(),
        }
    }

    /// Number of currently active uncancelled timers.
    pub fn active_count(&self) -> usize {
        self.active_count
    }

    /// Schedule a timer for `conn_key` at `deadline_ms`.
    pub fn schedule(&mut self, deadline_ms: u64, conn_key: u64, kind: TimerKind) -> TimerId {
        let generation = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        let entry = TimerEntry {
            generation,
            deadline_ms,
            conn_key,
            kind,
        };
        let idx = if let Some(free) = self.free_list.pop() {
            self.entries[free] = Some(entry);
            free
        } else {
            let idx = self.entries.len();
            self.entries.push(Some(entry));
            idx
        };
        self.active_count += 1;
        self.insert_slot(idx, generation, deadline_ms);
        TimerId { idx, generation }
    }

    /// Cancel an existing timer; returns `true` if still active.
    pub fn cancel(&mut self, id: TimerId) -> bool {
        let Some(slot) = self.entries.get_mut(id.idx) else {
            return false;
        };
        let Some(entry) = slot else {
            return false;
        };
        if entry.generation != id.generation {
            return false;
        }
        *slot = None;
        self.free_list.push(id.idx);
        self.active_count -= 1;
        true
    }

    /// Advance the wheel to `now_ms` and return all expired `(conn_key, kind, id)` tuples.
    pub fn advance_to(&mut self, now_ms: u64) -> Vec<(u64, TimerKind, TimerId)> {
        let mut fired = Vec::new();
        while self.cursor_ms <= now_ms {
            let l0_idx = (self.cursor_ms as usize) & (L0_SIZE - 1);
            if l0_idx == 0 {
                self.cascade_l1();
            }
            let bucket = std::mem::take(&mut self.l0[l0_idx]);
            for (idx, generation) in bucket {
                let Some(entry) = self.entries.get(idx).and_then(|e| e.as_ref()) else {
                    continue;
                };
                if entry.generation != generation {
                    continue;
                }
                if entry.deadline_ms <= now_ms {
                    let conn_key = entry.conn_key;
                    let kind = entry.kind;
                    self.entries[idx] = None;
                    self.free_list.push(idx);
                    self.active_count -= 1;
                    fired.push((conn_key, kind, TimerId { idx, generation }));
                } else {
                    let deadline_ms = entry.deadline_ms;
                    self.insert_slot(idx, generation, deadline_ms);
                }
            }
            if self.active_count == 0 {
                self.cursor_ms = now_ms + 1;
                break;
            }
            self.cursor_ms += 1;
        }
        fired
    }

    /// Return the earliest deadline among active timers, if any.
    pub fn next_deadline(&self) -> Option<u64> {
        if self.active_count == 0 {
            return None;
        }
        self.entries
            .iter()
            .filter_map(|e| e.as_ref().map(|t| t.deadline_ms))
            .min()
    }

    fn cascade_l1(&mut self) {
        let l1_idx = ((self.cursor_ms >> L0_SHIFT) as usize) & (L1_SIZE - 1);
        let bucket = std::mem::take(&mut self.l1[l1_idx]);
        for (idx, generation) in bucket {
            if let Some(entry) = self.entries.get(idx).and_then(|e| e.as_ref())
                && entry.generation == generation
            {
                let deadline_ms = entry.deadline_ms;
                self.insert_slot(idx, generation, deadline_ms);
            }
        }
        if l1_idx == 0 && !self.overflow.is_empty() {
            let overflow = std::mem::take(&mut self.overflow);
            for (idx, generation) in overflow {
                if let Some(entry) = self.entries.get(idx).and_then(|e| e.as_ref())
                    && entry.generation == generation
                {
                    let deadline_ms = entry.deadline_ms;
                    self.insert_slot(idx, generation, deadline_ms);
                }
            }
        }
    }

    fn insert_slot(&mut self, idx: usize, generation: u64, deadline_ms: u64) {
        let delta = deadline_ms.saturating_sub(self.cursor_ms);
        if delta < L0_SIZE as u64 {
            let slot = (deadline_ms.max(self.cursor_ms) as usize) & (L0_SIZE - 1);
            self.l0[slot].push((idx, generation));
        } else if delta < (L0_SIZE * L1_SIZE) as u64 {
            let slot = ((deadline_ms >> L0_SHIFT) as usize) & (L1_SIZE - 1);
            self.l1[slot].push((idx, generation));
        } else {
            self.overflow.push((idx, generation));
        }
    }
}
