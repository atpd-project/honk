use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use honk_transport::session::*;

#[path = "tests/admission.rs"]
mod admission;

#[derive(Debug)]
struct TestSession {
    streams: AtomicUsize,
    closed: AtomicBool,
    state: AtomicUsize,
}

impl TestSession {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            streams: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
            state: AtomicUsize::new(0),
        })
    }
}

impl ManagedSession for TestSession {
    fn active_streams(&self) -> usize {
        self.streams.load(Ordering::Relaxed)
    }
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }
    fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
    }
    fn state(&self) -> SessionState {
        match self.state.load(Ordering::Relaxed) {
            _ if self.is_closed() => SessionState::Closed,
            0 => SessionState::Active,
            _ => SessionState::Draining,
        }
    }
    fn begin_drain(&self) {
        self.state.store(1, Ordering::Relaxed);
    }
}

fn pool(config: SessionPoolConfig) -> SessionPool<TestSession> {
    SessionPool::new(config)
}

#[derive(Debug)]
struct ReservedTestSession {
    closed: AtomicBool,
    draining: AtomicBool,
    stream_permits: Arc<tokio::sync::Semaphore>,
    capacity: usize,
    // Occupy the last slot after offer's snapshot but before its reservation.
    compete_on_reserve: AtomicBool,
}

impl ReservedTestSession {
    fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            closed: AtomicBool::new(false),
            draining: AtomicBool::new(false),
            stream_permits: Arc::new(tokio::sync::Semaphore::new(capacity)),
            capacity,
            compete_on_reserve: AtomicBool::new(false),
        })
    }
}

impl ManagedSession for ReservedTestSession {
    fn active_streams(&self) -> usize {
        self.capacity - self.stream_permits.available_permits()
    }
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }
    fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
    }
    fn state(&self) -> SessionState {
        if self.is_closed() {
            SessionState::Closed
        } else if self.draining.load(Ordering::Relaxed) {
            SessionState::Draining
        } else {
            SessionState::Active
        }
    }
    fn begin_drain(&self) {
        self.draining.store(true, Ordering::Relaxed);
    }
    fn try_reserve(self: &Arc<Self>) -> Option<SessionPermit<Self>> {
        if self.state() != SessionState::Active {
            return None;
        }
        let competing = self.compete_on_reserve.load(Ordering::Relaxed).then(|| {
            Arc::clone(&self.stream_permits)
                .try_acquire_owned()
                .unwrap()
        });
        let permit = Arc::clone(&self.stream_permits).try_acquire_owned();
        drop(competing);
        let permit = permit.ok()?;
        if self.state() != SessionState::Active {
            drop(permit);
            return None;
        }
        Some(SessionPermit::new(Arc::clone(self), permit))
    }
}

#[tokio::test]
async fn warm_session_starts_feedback_before_blocked_open() {
    let pool = Arc::new(SessionPool::new(SessionPoolConfig {
        max_streams_per_session: 1,
        ..Default::default()
    }));
    let session = ReservedTestSession::new(1);
    pool.insert(&session);
    let generation = Arc::new(
        crate::runtime::OutboundRuntimeRegistry::build_reusing(&[], 1, None)
            .unwrap()
            .0,
    );
    let feedback_started = Arc::new(AtomicBool::new(false));
    let open_entered = Arc::new(tokio::sync::Notify::new());
    let release_open = Arc::new(tokio::sync::Notify::new());
    let task = {
        let pool = Arc::clone(&pool);
        let generation = Arc::clone(&generation);
        let feedback_started = Arc::clone(&feedback_started);
        let open_entered = Arc::clone(&open_entered);
        let release_open = Arc::clone(&release_open);
        let feedback_started_for_open = Arc::clone(&feedback_started);
        tokio::spawn(async move {
            generation
                .dial_scope(move || feedback_started.store(true, Ordering::Release))
                .scope(pool.open_with(
                    || async { anyhow::bail!("warm session must not dial") },
                    move |_session, permit| {
                        let feedback_started = Arc::clone(&feedback_started_for_open);
                        let open_entered = Arc::clone(&open_entered);
                        let release_open = Arc::clone(&release_open);
                        async move {
                            assert!(feedback_started.load(Ordering::Acquire));
                            open_entered.notify_one();
                            release_open.notified().await;
                            drop(permit);
                            Ok::<_, OpenError>(())
                        }
                    },
                ))
                .await
        })
    };

    tokio::time::timeout(Duration::from_secs(1), open_entered.notified())
        .await
        .expect("warm logical open did not start");
    assert!(feedback_started.load(Ordering::Acquire));
    release_open.notify_one();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn session_capacity_refusals_score_as_rejected() {
    let pool = Arc::new(SessionPool::new(SessionPoolConfig {
        max_sessions: 1,
        max_streams_per_session: 1,
        ..Default::default()
    }));
    let session = ReservedTestSession::new(1);
    pool.insert(&session);
    session.compete_on_reserve.store(true, Ordering::Relaxed);
    let error = pool
        .open_with(
            || async { unreachable!("the offered session has capacity") },
            |_session, _permit| async { Ok::<_, OpenError>(()) },
        )
        .await
        .expect_err("both reservations must lose the last stream slot");
    assert_eq!(
        crate::ScoreOutcome::from_error(&error),
        crate::ScoreOutcome::Rejected
    );

    let detached_pool = Arc::new(SessionPool::new(SessionPoolConfig {
        max_sessions: 1,
        ..Default::default()
    }));
    let SpeculativeCheckout::Detached(mut reservation) =
        detached_pool.checkout_speculative().await.unwrap()
    else {
        panic!("empty pool must reserve a detached dial");
    };
    let busy = ReservedTestSession::new(1);
    let _held = busy.try_reserve().unwrap();
    let error = reservation.attach(&busy).unwrap_err();
    assert_eq!(
        crate::ScoreOutcome::from_error(&error),
        crate::ScoreOutcome::Rejected
    );
}
