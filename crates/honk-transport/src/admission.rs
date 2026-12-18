//! Generation-local and process-wide physical dial admission.

use std::future::Future;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock};
use std::task::Poll;

type ServerPin = (Box<str>, IpAddr);

/// Addresses selected by a probe's captured resolver for its physical entry.
#[derive(Clone, Default)]
pub struct PinnedServers(Option<Arc<(ServerPin, Option<ServerPin>)>>);

#[cfg(feature = "owned-tasks")]
impl PinnedServers {
    pub fn new(primary: (&str, IpAddr), secondary: Option<(&str, IpAddr)>) -> Self {
        fn pin((host, ip): (&str, IpAddr)) -> Option<ServerPin> {
            // Literals already resolve to themselves, unless the captured resolver
            // normalized an IPv4-mapped address.
            let literal = host.trim_matches(['[', ']']).parse::<IpAddr>();
            (!literal.is_ok_and(|literal| literal == ip))
                .then(|| (server_pin_name(host).into(), ip))
        }

        let primary = pin(primary);
        // A secondary spelling may still need a pin after eliding a literal primary.
        let secondary = secondary
            .filter(|(host, _)| {
                primary
                    .as_ref()
                    .is_none_or(|(name, _)| !name.eq_ignore_ascii_case(server_pin_name(host)))
            })
            .and_then(pin);
        let pins = match primary {
            Some(primary) => Some((primary, secondary)),
            None => secondary.map(|only| (only, None)),
        };
        Self(pins.map(Arc::new))
    }
}

fn server_pin_name(host: &str) -> &str {
    host.trim_matches(['[', ']']).trim_end_matches('.')
}

#[derive(Clone)]
struct DialAdmission {
    generation: Arc<tokio::sync::Semaphore>,
    process: Arc<tokio::sync::Semaphore>,
    endpoints: PinnedServers,
}

impl DialAdmission {
    fn for_gates(
        generation: &Arc<tokio::sync::Semaphore>,
        process: &Arc<tokio::sync::Semaphore>,
    ) -> Self {
        Self {
            generation: Arc::clone(generation),
            process: Arc::clone(process),
            endpoints: PinnedServers::default(),
        }
    }

    fn standalone() -> Self {
        STANDALONE_DIAL_ADMISSION.clone()
    }

    fn matches_gates(
        &self,
        generation: &Arc<tokio::sync::Semaphore>,
        process: &Arc<tokio::sync::Semaphore>,
    ) -> bool {
        Arc::ptr_eq(&self.generation, generation) && Arc::ptr_eq(&self.process, process)
    }

    async fn acquire(self) -> DialPermit {
        let generation = Arc::clone(&self.generation)
            .acquire_owned()
            .await
            .expect("dial semaphore is never closed");
        let process = Arc::clone(&self.process)
            .acquire_owned()
            .await
            .expect("dial ceiling semaphore is never closed");
        DialPermit {
            _generation: generation,
            _process: process,
        }
    }
}

static STANDALONE_DIAL_ADMISSION: LazyLock<DialAdmission> = LazyLock::new(|| DialAdmission {
    generation: Arc::new(tokio::sync::Semaphore::new(
        tokio::sync::Semaphore::MAX_PERMITS,
    )),
    process: Arc::new(tokio::sync::Semaphore::new(
        tokio::sync::Semaphore::MAX_PERMITS,
    )),
    endpoints: PinnedServers::default(),
});

#[derive(Default)]
struct DialPermits {
    first: Option<DialPermit>,
    extra: Vec<DialPermit>,
}

#[derive(Default)]
struct Progress {
    started: bool,
    pending: usize,
    on_start: Option<Box<dyn FnOnce() + Send>>,
}

/// One logical dial's physical admission, retained permits, and start boundary.
pub struct DialScope {
    admission: DialAdmission,
    permits: parking_lot::Mutex<DialPermits>,
    progress: Arc<parking_lot::Mutex<Progress>>,
}

impl DialScope {
    fn new(admission: DialAdmission, on_start: Option<Box<dyn FnOnce() + Send>>) -> Arc<Self> {
        Arc::new(Self {
            admission,
            permits: parking_lot::Mutex::new(DialPermits::default()),
            progress: Arc::new(parking_lot::Mutex::new(Progress {
                on_start,
                ..Default::default()
            })),
        })
    }

    /// Start once before a physical attempt or a logical open on reused state.
    pub fn start(&self) {
        let callback = {
            let mut state = self.progress.lock();
            state.started = true;
            state.on_start.take()
        };
        if let Some(callback) = callback {
            callback();
        }
    }

    /// Whether an unstarted dial is currently blocked on physical admission.
    /// Snapshot before cancelling the scoped future, which removes its waiters.
    pub fn is_waiting_for_admission(&self) -> bool {
        let state = self.progress.lock();
        !state.started && state.pending > 0
    }

    /// Completed paths without a physical or logical start retain the
    /// completion fallback; cancellation never starts untouched work.
    pub async fn scope<F>(self: &Arc<Self>, future: F) -> F::Output
    where
        F: Future,
    {
        let output = DIAL_SCOPE.scope(Arc::clone(self), future).await;
        self.start();
        output
    }

    async fn acquire(&self) -> DialPermit {
        let mut acquire = std::pin::pin!(self.admission.clone().acquire());
        let mut waiter = DialWaiter {
            scope: self,
            pending: false,
        };
        std::future::poll_fn(|cx| {
            // Poll and publish under the same lock so a timeout cannot see
            // a gap between leaving admission and starting the attempt.
            let mut state = self.progress.lock();
            match acquire.as_mut().poll(cx) {
                Poll::Pending => {
                    if !waiter.pending {
                        state.pending += 1;
                        waiter.pending = true;
                    }
                    Poll::Pending
                }
                Poll::Ready(permit) => {
                    if waiter.pending {
                        state.pending -= 1;
                        waiter.pending = false;
                    }
                    state.started = true;
                    let callback = state.on_start.take();
                    drop(state);
                    if let Some(callback) = callback {
                        callback();
                    }
                    Poll::Ready(permit)
                }
            }
        })
        .await
    }
}

struct DialWaiter<'a> {
    scope: &'a DialScope,
    pending: bool,
}

impl Drop for DialWaiter<'_> {
    fn drop(&mut self) {
        if self.pending {
            self.scope.progress.lock().pending -= 1;
        }
    }
}

tokio::task_local! {
    static DIAL_SCOPE: Arc<DialScope>;
}

/// One physical proxy dial admitted by both its generation and the shared
/// process descriptor partition.
pub struct DialPermit {
    _generation: tokio::sync::OwnedSemaphorePermit,
    _process: tokio::sync::OwnedSemaphorePermit,
}

/// Captured logical operation state for spawned child work. Clones share
/// successful permits and the first-dial callback with their parent.
#[derive(Clone)]
pub struct CapturedDialScope(
    Arc<DialScope>,
    Option<super::flow_observation::FlowObserver>,
    #[cfg(feature = "owned-tasks")] Option<std::sync::Weak<super::tasks::TaskOwner>>,
);

impl CapturedDialScope {
    pub fn without_observer(mut self) -> Self {
        self.1 = None;
        self
    }

    /// One physical TCP/TLS/H2 setup, with independent retained credits and the
    /// initiating operation's existing cancellation/start feedback.
    pub fn physical_setup(&self) -> Self {
        Self(
            Arc::new(DialScope {
                admission: self.0.admission.clone(),
                permits: parking_lot::Mutex::new(DialPermits::default()),
                progress: Arc::clone(&self.0.progress),
            }),
            self.1.clone(),
            #[cfg(feature = "owned-tasks")]
            self.2.clone(),
        )
    }

    pub fn is_waiting_for_admission(&self) -> bool {
        self.0.is_waiting_for_admission()
    }

    fn standalone() -> Self {
        Self(
            DialScope::new(DialAdmission::standalone(), None),
            super::flow_observation::current(),
            #[cfg(feature = "owned-tasks")]
            super::tasks::capture_owner(),
        )
    }

    pub fn scope<F>(self, future: F) -> impl Future<Output = F::Output>
    where
        F: Future,
    {
        let suppressed = super::flow_observation::is_suppressed();
        let captured = if suppressed {
            self.without_observer()
        } else {
            self
        };
        async move {
            let future = DIAL_SCOPE.scope(captured.0, future);
            // Inert builds skip this wrapper so the dial future gains no state.
            #[cfg(feature = "flow-observation")]
            let future = async {
                if suppressed || super::flow_observation::is_suppressed() {
                    super::flow_observation::without(future).await
                } else {
                    super::flow_observation::scope(captured.1, future).await
                }
            };
            #[cfg(feature = "owned-tasks")]
            return super::tasks::scope_owner(captured.2, future).await;
            #[cfg(not(feature = "owned-tasks"))]
            future.await
        }
    }
}

/// Reusable admission identity for autonomous dial operations. Each scoped
/// future receives its own permit-holding operation scope.
#[derive(Clone)]
pub struct CapturedDialAdmission(
    DialAdmission,
    #[cfg(feature = "owned-tasks")] Option<std::sync::Weak<super::tasks::TaskOwner>>,
);

impl CapturedDialAdmission {
    fn standalone() -> Self {
        Self(
            DialAdmission::standalone(),
            #[cfg(feature = "owned-tasks")]
            super::tasks::capture_owner(),
        )
    }

    pub async fn scope<F>(self, future: F) -> F::Output
    where
        F: Future,
    {
        let future = DIAL_SCOPE.scope(DialScope::new(self.0, None), future);
        let future = super::flow_observation::without(future);
        #[cfg(feature = "owned-tasks")]
        return super::tasks::scope_owner(self.1, future).await;
        #[cfg(not(feature = "owned-tasks"))]
        future.await
    }
}

pub fn capture_dial_scope() -> CapturedDialScope {
    DIAL_SCOPE
        .try_with(|scope| {
            CapturedDialScope(
                Arc::clone(scope),
                super::flow_observation::current(),
                #[cfg(feature = "owned-tasks")]
                super::tasks::capture_owner(),
            )
        })
        .unwrap_or_else(|_| CapturedDialScope::standalone())
}

pub fn try_capture_dial_admission() -> Option<CapturedDialAdmission> {
    DIAL_SCOPE
        .try_with(|scope| {
            CapturedDialAdmission(
                scope.admission.clone(),
                #[cfg(feature = "owned-tasks")]
                super::tasks::capture_owner(),
            )
        })
        .ok()
}

pub fn capture_dial_admission() -> CapturedDialAdmission {
    try_capture_dial_admission().unwrap_or_else(CapturedDialAdmission::standalone)
}

pub fn pinned_server_address(host: &str) -> Option<IpAddr> {
    DIAL_SCOPE
        .try_with(|scope| {
            let (primary, secondary) = scope.admission.endpoints.0.as_deref()?;
            let host = server_pin_name(host);
            std::iter::once(primary)
                .chain(secondary.as_ref())
                .find_map(|(name, ip)| name.eq_ignore_ascii_case(host).then_some(*ip))
        })
        .ok()
        .flatten()
}

pub async fn admit_physical_dial<T, E, F>(future: F) -> Result<T, E>
where
    F: Future<Output = Result<T, E>>,
{
    admit_replacement_dial(future, false).await
}

/// Reuse one retained permit only after dropping a socket dialed in this scope.
/// Supplied sockets must acquire fresh admission even when siblings hold permits.
pub async fn admit_replacement_dial<T, E, F>(future: F, reuse_existing: bool) -> Result<T, E>
where
    F: Future<Output = Result<T, E>>,
{
    let scope = DIAL_SCOPE.try_with(Arc::clone).ok();
    let retained = scope.as_ref().filter(|_| reuse_existing).and_then(|scope| {
        let mut held = scope.permits.lock();
        held.extra.pop().or_else(|| held.first.take())
    });
    let permit = match retained {
        Some(permit) => permit,
        None => match &scope {
            Some(scope) => scope.acquire().await,
            None => DialAdmission::standalone().acquire().await,
        },
    };
    let result = future.await;
    if result.is_ok()
        && let Some(scope) = scope
    {
        let mut held = scope.permits.lock();
        if held.first.is_none() {
            held.first = Some(permit);
        } else {
            held.extra.push(permit);
        }
    }
    result
}

/// Start the current scoped logical dial, if it has not started already.
///
/// Reused sessions and QUIC connections have no new physical admission to
/// trigger the callback before their logical open can block.
pub fn start_scoped_dial() {
    let _ = DIAL_SCOPE.try_with(|scope| scope.start());
}

/// Acquire generation-local admission before the shared process gate so
/// low configured limits cannot hoard process capacity while waiting.
pub async fn acquire_dial_permit_for_gates(
    generation: &Arc<tokio::sync::Semaphore>,
    process: &Arc<tokio::sync::Semaphore>,
) -> DialPermit {
    DialAdmission::for_gates(generation, process)
        .acquire()
        .await
}

/// Bind pre-resolved entry addresses to this operation and its session factories.
#[cfg(feature = "owned-tasks")]
pub async fn scope_server_pins_for_gates<F>(
    generation: &Arc<tokio::sync::Semaphore>,
    process: &Arc<tokio::sync::Semaphore>,
    pins: PinnedServers,
    future: F,
) -> F::Output
where
    F: Future,
{
    if pins.0.is_none() {
        return scope_dials_for_gates(generation, process, future).await;
    }
    let mut admission = DialAdmission::for_gates(generation, process);
    admission.endpoints = pins;
    DIAL_SCOPE
        .scope(DialScope::new(admission, None), future)
        .await
}

/// Pin one configured server against the standalone admission gate.
#[cfg(feature = "owned-tasks")]
pub async fn scope_standalone_pinned_dials<F>(host: &str, ip: IpAddr, future: F) -> F::Output
where
    F: Future,
{
    let mut admission = DialAdmission::standalone();
    admission.endpoints = PinnedServers::new((host, ip), None);
    DIAL_SCOPE
        .scope(DialScope::new(admission, None), future)
        .await
}

/// Bind physical attempts made by `future` to the given generation/process gates.
pub async fn scope_dials_for_gates<F>(
    generation: &Arc<tokio::sync::Semaphore>,
    process: &Arc<tokio::sync::Semaphore>,
    future: F,
) -> F::Output
where
    F: Future,
{
    if DIAL_SCOPE
        .try_with(|scope| scope.admission.matches_gates(generation, process))
        .unwrap_or(false)
    {
        return future.await;
    }
    DIAL_SCOPE
        .scope(
            DialScope::new(DialAdmission::for_gates(generation, process), None),
            future,
        )
        .await
}

/// Create a logical dial scope whose start callback fires only once.
pub fn dial_scope_for_gates<C>(
    generation: &Arc<tokio::sync::Semaphore>,
    process: &Arc<tokio::sync::Semaphore>,
    on_start: C,
) -> Arc<DialScope>
where
    C: FnOnce() + Send + 'static,
{
    DialScope::new(
        DialAdmission::for_gates(generation, process),
        Some(Box::new(on_start)),
    )
}

/// Build a [`CapturedDialAdmission`] bound to the given generation/process gates.
pub fn captured_dial_admission_for_gates(
    generation: &Arc<tokio::sync::Semaphore>,
    process: &Arc<tokio::sync::Semaphore>,
    #[cfg(feature = "owned-tasks")] owner: Option<std::sync::Weak<super::tasks::TaskOwner>>,
) -> CapturedDialAdmission {
    CapturedDialAdmission(
        DialAdmission::for_gates(generation, process),
        #[cfg(feature = "owned-tasks")]
        owner,
    )
}
