use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Duration;

use crate::inbound::StreamEvent;

/// Emergency session-wide frame cap. Tripping it reaps the most-stalled
/// parked stream on the spot when it is past the grace; while every
/// stalled stream is inside the grace the demux waits bounded
/// [`OVERFLOW_EMERGENCY_WAIT`] rounds for reader progress (woken by
/// flushes).
pub const SESSION_OVERFLOW_HARD_CAP: usize = 768;
/// Terminal events (Fin/Error) parked per stream.
const MAX_OVERFLOW_TERMINAL_EVENTS: usize = 2;
/// How long a parked stream may go without flush progress before it is
/// eligible for reaping once a resource gate trips.
pub const OVERFLOW_STALL_GRACE: Duration = Duration::from_secs(3);
/// One bounded wait round at an emergency hard cap with no stream past
/// the grace.
pub const OVERFLOW_EMERGENCY_WAIT: Duration = Duration::from_millis(100);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OverflowUsage {
    pub frames: usize,
    pub bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OverflowVictim {
    pub sid: u32,
    pub session: OverflowUsage,
    pub stream: OverflowUsage,
    pub stalled_for: Duration,
}

pub struct StreamOverflow<E> {
    events: VecDeque<StreamEvent<E>>,
    /// Data frames only: terminal events bypass the frame quota.
    frames: usize,
    bytes: usize,
    terminal_events: usize,
    last_progress_at: Option<tokio::time::Instant>,
}

impl<E> Default for StreamOverflow<E> {
    fn default() -> Self {
        Self {
            events: VecDeque::new(),
            frames: 0,
            bytes: 0,
            terminal_events: 0,
            last_progress_at: None,
        }
    }
}

pub struct OverflowState<E> {
    streams: HashMap<u32, StreamOverflow<E>>,
    frames: usize,
    bytes: usize,
    pub flushing: HashSet<u32>,
    pub flush_requested: HashSet<u32>,
}

impl<E> Default for OverflowState<E> {
    fn default() -> Self {
        Self {
            streams: HashMap::new(),
            frames: 0,
            bytes: 0,
            flushing: HashSet::new(),
            flush_requested: HashSet::new(),
        }
    }
}

pub enum OverflowAction<E> {
    Parked,
    /// A terminal event past the per-stream cap: the stream is already
    /// terminating, so dropping it is harmless.
    Dropped,
    /// Emergency-cap reap: the caller kills the victim outside the lock
    /// and retries with the returned event.
    Kill(OverflowVictim, StreamEvent<E>),
    /// Hard cap with every stalled stream inside the grace: the caller
    /// waits up to the given bound for flush progress, then retries with
    /// the returned event.
    Wait(StreamEvent<E>, Duration),
}

impl<E> OverflowState<E> {
    pub fn has(&self, sid: u32) -> bool {
        self.streams.contains_key(&sid)
    }

    pub fn usage(&self) -> OverflowUsage {
        OverflowUsage {
            frames: self.frames,
            bytes: self.bytes,
        }
    }

    pub fn stream_usage(&self, sid: u32) -> OverflowUsage {
        self.streams
            .get(&sid)
            .map(|stream| OverflowUsage {
                frames: stream.frames,
                bytes: stream.bytes,
            })
            .unwrap_or_default()
    }

    /// Time since the reader last made flush progress on this stream (or
    /// since the first park, if it never has).
    pub fn stalled_for(&self, sid: u32) -> Duration {
        self.streams
            .get(&sid)
            .and_then(|stream| stream.last_progress_at)
            .map(|progress| progress.elapsed())
            .unwrap_or_default()
    }

    pub fn last_progress_at(&self, sid: u32) -> Option<tokio::time::Instant> {
        self.streams
            .get(&sid)
            .and_then(|stream| stream.last_progress_at)
    }

    pub fn restore_last_progress_at(&mut self, sid: u32, progress: Option<tokio::time::Instant>) {
        if let (Some(stream), Some(progress)) = (self.streams.get_mut(&sid), progress) {
            stream.last_progress_at = Some(progress);
        }
    }

    /// A parked frame reached the stream queue: the consumer is alive.
    pub fn note_progress(&mut self, sid: u32) {
        if let Some(stream) = self.streams.get_mut(&sid) {
            stream.last_progress_at = Some(tokio::time::Instant::now());
        }
    }

    /// (data frames, payload bytes) — terminal events bypass the quota.
    fn event_weight(event: &StreamEvent<E>) -> (usize, usize) {
        match event {
            StreamEvent::Data(data) => (1, data.len()),
            StreamEvent::Fin | StreamEvent::Error(_) => (0, 0),
        }
    }

    pub fn push_back(&mut self, sid: u32, event: StreamEvent<E>) {
        let (frames, bytes) = Self::event_weight(&event);
        let stream = self.streams.entry(sid).or_default();
        stream
            .last_progress_at
            .get_or_insert_with(tokio::time::Instant::now);
        stream.events.push_back(event);
        stream.frames += frames;
        stream.bytes += bytes;
        stream.terminal_events += usize::from(frames == 0);
        self.frames += frames;
        self.bytes += bytes;
    }

    pub fn push_front(&mut self, sid: u32, event: StreamEvent<E>) {
        let (frames, bytes) = Self::event_weight(&event);
        let stream = self.streams.entry(sid).or_default();
        stream
            .last_progress_at
            .get_or_insert_with(tokio::time::Instant::now);
        stream.events.push_front(event);
        stream.frames += frames;
        stream.bytes += bytes;
        stream.terminal_events += usize::from(frames == 0);
        self.frames += frames;
        self.bytes += bytes;
    }

    pub fn pop_front(&mut self, sid: u32) -> Option<StreamEvent<E>> {
        let (event, empty) = {
            let stream = self.streams.get_mut(&sid)?;
            let event = stream.events.pop_front()?;
            let (frames, bytes) = Self::event_weight(&event);
            stream.frames -= frames;
            stream.bytes -= bytes;
            stream.terminal_events -= usize::from(frames == 0);
            self.frames -= frames;
            self.bytes -= bytes;
            (event, stream.events.is_empty())
        };
        if empty {
            self.streams.remove(&sid);
        }
        Some(event)
    }

    pub fn remove_stream(&mut self, sid: u32) -> OverflowUsage {
        let Some(stream) = self.streams.remove(&sid) else {
            return OverflowUsage::default();
        };
        self.frames -= stream.frames;
        self.bytes -= stream.bytes;
        OverflowUsage {
            frames: stream.frames,
            bytes: stream.bytes,
        }
    }

    pub fn clear(&mut self) -> OverflowUsage {
        let usage = self.usage();
        self.streams.clear();
        self.frames = 0;
        self.bytes = 0;
        usage
    }

    pub fn request_flush(&mut self, sid: u32) -> bool {
        if self.flushing.insert(sid) {
            true
        } else {
            self.flush_requested.insert(sid);
            false
        }
    }

    pub fn finish_flush(&mut self, sid: u32) -> bool {
        if self.flush_requested.remove(&sid) {
            true
        } else {
            self.flushing.remove(&sid);
            false
        }
    }

    pub fn cancel_flush(&mut self, sid: u32) {
        self.flushing.remove(&sid);
        self.flush_requested.remove(&sid);
    }

    /// The parked stream with the oldest flush progress (ties to the
    /// lowest sid): the prime stuck-consumer suspect at a session cap.
    fn most_stalled_stream(&self) -> Option<u32> {
        self.streams
            .iter()
            .filter_map(|(&sid, stream)| stream.last_progress_at.map(|at| (at, sid)))
            .min()
            .map(|(_, sid)| sid)
    }

    /// The most-stalled parked stream among those past
    /// [`OVERFLOW_STALL_GRACE`] without flush progress.
    fn most_stalled_past_grace(&self) -> Option<u32> {
        self.streams
            .iter()
            .filter_map(|(&sid, stream)| stream.last_progress_at.map(|at| (at, sid)))
            .filter(|(at, _)| at.elapsed() >= OVERFLOW_STALL_GRACE)
            .min()
            .map(|(_, sid)| sid)
    }

    /// Detach a parked stream's overflow and snapshot its usage for the
    /// kill log line.
    pub fn take_victim(&mut self, sid: u32) -> OverflowVictim {
        let victim = OverflowVictim {
            sid,
            session: self.usage(),
            stream: self.stream_usage(sid),
            stalled_for: self.stalled_for(sid),
        };
        self.remove_stream(sid);
        victim
    }

    /// Emergency session-wide bound on parked data frames.
    fn at_hard_cap(&self) -> bool {
        self.frames >= SESSION_OVERFLOW_HARD_CAP
    }

    /// One wait round at a hard cap, clamped to the nearest grace expiry.
    fn emergency_wait(&self) -> Duration {
        let remaining = self
            .most_stalled_stream()
            .map(|sid| OVERFLOW_STALL_GRACE.saturating_sub(self.stalled_for(sid)))
            .unwrap_or(OVERFLOW_EMERGENCY_WAIT);
        remaining.min(OVERFLOW_EMERGENCY_WAIT)
    }

    /// Admit an overflow-bound event, parking it inline or returning the
    /// verdict for the caller to execute outside the lock.
    pub fn admit(&mut self, sid: u32, event: StreamEvent<E>) -> OverflowAction<E> {
        if !matches!(event, StreamEvent::Data(_)) {
            let terminals = self
                .streams
                .get(&sid)
                .map(|stream| stream.terminal_events)
                .unwrap_or_default();
            if terminals >= MAX_OVERFLOW_TERMINAL_EVENTS {
                return OverflowAction::Dropped;
            }
            self.push_back(sid, event);
            return OverflowAction::Parked;
        }
        if !self.at_hard_cap() {
            self.push_back(sid, event);
            return OverflowAction::Parked;
        }
        if let Some(victim_sid) = self.most_stalled_past_grace() {
            return OverflowAction::Kill(self.take_victim(victim_sid), event);
        }
        OverflowAction::Wait(event, self.emergency_wait())
    }
}
