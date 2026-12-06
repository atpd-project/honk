use super::super::h2_io::{DataProgress, FlushProgress};
use super::upload::UploadLane;
use super::{CONNECTION_WINDOW, MAX_REQUESTS, RECEIVE_WINDOW, STREAM_WRITE};
use crate::proxy::AsyncReadWrite;
use crate::session::{IdleClock, ManagedSession, OpenError, SessionPermit, SessionState};
use bytes::{Buf, Bytes};
use parking_lot::Mutex;
use std::{
    future::{Future, poll_fn},
    io,
    pin::Pin,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    sync::{Notify, Semaphore, mpsc},
    time::Instant,
};
pub(super) type TrackedIo = super::super::h2_io::TrackedIo<IoProgress>;
pub(super) type QueuedData = super::super::h2_io::QueuedData<QueueProgress>;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum TerminalState {
    Active,
    Draining,
    Closed,
    CleanEnd,
}

impl TerminalState {
    fn from_raw(state: u8) -> Self {
        match state {
            0 => Self::Active,
            1 => Self::Draining,
            2 => Self::Closed,
            3 => Self::CleanEnd,
            _ => unreachable!("invalid carrier state"),
        }
    }
    fn session_state(self) -> SessionState {
        match self {
            Self::Active => SessionState::Active,
            Self::Draining => SessionState::Draining,
            Self::Closed | Self::CleanEnd => SessionState::Closed,
        }
    }
}

#[derive(Debug)]
pub(super) struct IoProgress {
    pub(super) flushed: AtomicBool,
    pub(super) changed: Notify,
}
impl Default for IoProgress {
    fn default() -> Self {
        Self {
            flushed: AtomicBool::new(false),
            changed: Notify::new(),
        }
    }
}
impl FlushProgress for IoProgress {
    fn writing(&self) {
        self.flushed.store(false, Ordering::Release);
    }
    fn flushed(&self) {
        self.flushed.store(true, Ordering::Release);
        self.changed.notify_waiters();
    }
}

#[derive(Debug)]
pub(super) struct QueueProgress {
    pub(super) pending: Arc<AtomicUsize>,
    pub(super) io: Arc<IoProgress>,
}

impl DataProgress for QueueProgress {
    fn released(&self, _remaining: usize) {
        // DATA ownership can end before the encoded frame reaches physical I/O.
        self.io.writing();
        self.pending.fetch_sub(1, Ordering::AcqRel);
        self.io.changed.notify_waiters();
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct CarrierSettings {
    pub(super) max_requests: Option<usize>,
    pub(super) keep_alive_period: Option<Duration>,
}

pub(super) type H3Send = h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
pub(super) type H3Recv = h3::client::RequestStream<h3_quinn::RecvStream, Bytes>;
pub(super) type H3ResponseOutcome = (H3Recv, Result<http::Response<()>, h3::error::StreamError>);

pub(super) struct H1Chunk(QueuedData);

pub(super) struct H1Body {
    rx: mpsc::Receiver<H1Chunk>,
}

impl hyper::body::Body for H1Body {
    type Data = QueuedData;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(H1Chunk(data))) => {
                Poll::Ready(Some(Ok(hyper::body::Frame::data(data))))
            }
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

pub(super) struct H1SendStream {
    tx: Option<mpsc::Sender<H1Chunk>>,
    finished: bool,
    session: Arc<XhttpSession>,
}

impl H1SendStream {
    pub(super) fn send_data(&mut self, data: QueuedData, end: bool) -> io::Result<()> {
        if self.finished {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "XHTTP HTTP/1.1 stream already closed",
            ));
        }
        let has_bytes = data.remaining() > 0;
        if has_bytes {
            let Some(tx) = &self.tx else {
                return Err(self.session.stopped());
            };
            if tx.try_send(H1Chunk(data)).is_err() {
                return Err(self.session.stopped());
            }
        }
        if end {
            self.finished = true;
            self.tx.take();
        }
        Ok(())
    }

    pub(super) fn cancel(&mut self) {
        if !self.finished {
            self.finished = true;
            self.tx.take();
            self.session.close();
        }
    }
}

impl Drop for H1SendStream {
    fn drop(&mut self) {
        if !self.finished {
            self.tx.take();
            self.session.close();
        }
    }
}

pub(super) struct H3SendStream {
    pub(super) send: Option<H3Send>,
    pub(super) finished: bool,
    pub(super) session: Arc<XhttpSession>,
}

impl H3SendStream {
    pub(super) fn cancel(&mut self) {
        if !self.finished {
            if let Some(mut send) = self.send.take() {
                send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
            }
            self.finished = true;
        }
    }
}

impl Drop for H3SendStream {
    fn drop(&mut self) {
        self.cancel();
    }
}

pub(super) enum SendStreamKind {
    H2(h2::SendStream<QueuedData>),
    H1(H1SendStream),
    H3(H3SendStream),
}

impl SendStreamKind {
    pub(super) fn cancel(&mut self) {
        match self {
            Self::H2(send) => send.send_reset(h2::Reason::CANCEL),
            Self::H1(send) => send.cancel(),
            Self::H3(send) => send.cancel(),
        }
    }
}

pub(super) enum ResponseFutureKind {
    H2(h2::client::ResponseFuture),
    H1(Pin<Box<dyn Future<Output = hyper::Result<hyper::Response<hyper::body::Incoming>>> + Send>>),
    H3(Pin<Box<dyn Future<Output = H3ResponseOutcome> + Send>>),
}

pub(super) enum RecvBodyKind {
    H2(h2::RecvStream),
    H1(hyper::body::Incoming),
    H3(H3Recv),
}

impl ResponseFutureKind {
    #[cfg(test)]
    pub(super) fn h2_response_mut(&mut self) -> &mut h2::client::ResponseFuture {
        match self {
            Self::H2(response) => response,
            _ => unreachable!("test expected H2 response future"),
        }
    }

    #[cfg(test)]
    pub(super) fn into_h2_response(self) -> h2::client::ResponseFuture {
        match self {
            Self::H2(response) => response,
            _ => unreachable!("test expected H2 response future"),
        }
    }
}

enum CarrierSender {
    H2(Mutex<h2::client::SendRequest<QueuedData>>),
    H1(Arc<tokio::sync::Mutex<hyper::client::conn::http1::SendRequest<H1Body>>>),
    H3(Mutex<h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>>),
}

pub(crate) struct XhttpSession {
    state: AtomicU8,
    created: Instant,
    idle: IdleClock,
    capacity: Arc<Semaphore>,
    max_concurrent: usize,
    peer_limit: AtomicUsize,
    total_requests: AtomicUsize,
    max_total_requests: Option<usize>,
    capacity_notify: OnceLock<Arc<Notify>>,
    sender: CarrierSender,
    driver: Mutex<Option<tokio::task::AbortHandle>>,
    failure: OnceLock<crate::SharedError>,
    pub(super) progress: Arc<IoProgress>,
}
impl std::fmt::Debug for XhttpSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XhttpSession")
            .field("state", &self.state())
            .finish_non_exhaustive()
    }
}
impl XhttpSession {
    fn terminal_state(&self) -> TerminalState {
        TerminalState::from_raw(self.state.load(Ordering::Acquire))
    }
    #[cfg(test)]
    pub(super) fn is_clean_end(&self) -> bool {
        self.terminal_state() == TerminalState::CleanEnd
    }
    pub(super) fn is_failed_terminal(&self) -> bool {
        self.terminal_state() == TerminalState::Closed
    }
    pub(super) fn has_total_budget(&self) -> bool {
        self.max_total_requests
            .is_none_or(|cap| self.total_requests.load(Ordering::Acquire) < cap)
    }
    pub(super) fn admits_more(&self) -> bool {
        self.state() == SessionState::Active && self.has_capacity() && self.has_total_budget()
    }
    // A reservation already counts toward active_streams: equality is legal here,
    // whereas admitting another reservation requires strictly fewer active streams.
    pub(super) fn reservation_fits(&self, limit: usize) -> bool {
        self.active_streams() <= limit
    }
    pub(super) fn reserved_lane_usable(&self) -> bool {
        self.state() == SessionState::Active
            && self.has_total_budget()
            && self.reservation_fits(self.peer_limit.load(Ordering::Acquire))
    }
    pub(super) fn wake(&self) {
        self.progress.changed.notify_waiters();
        if let Some(notify) = self.capacity_notify.get() {
            notify.notify_waiters();
        }
    }
    pub(super) fn error(&self, error: h2::Error) -> io::Error {
        let kind = error
            .get_io()
            .map(io::Error::kind)
            .unwrap_or(io::ErrorKind::ConnectionReset);
        if error.is_io() || (error.is_go_away() && error.reason() != Some(h2::Reason::NO_ERROR)) {
            let failure = self.failure.get_or_init(|| {
                crate::SharedError::fanout(crate::proxy::NodeFailure(error.into()).into())
            });
            io::Error::new(kind, failure.clone())
        } else {
            io::Error::new(kind, error)
        }
    }
    pub(super) fn h1_error(&self, error: hyper::Error) -> io::Error {
        let kind = if error.is_closed() || error.is_incomplete_message() || error.is_canceled() {
            io::ErrorKind::ConnectionReset
        } else {
            io::ErrorKind::Other
        };
        let failure = self.failure.get_or_init(|| {
            crate::SharedError::fanout(crate::proxy::NodeFailure(error.into()).into())
        });
        io::Error::new(kind, failure.clone())
    }
    pub(super) fn h3_stream_error(&self, error: h3::error::StreamError) -> io::Error {
        match &error {
            h3::error::StreamError::RemoteClosing => {
                self.begin_drain();
                io::Error::new(io::ErrorKind::ConnectionReset, error)
            }
            h3::error::StreamError::ConnectionError(conn) if !conn.is_h3_no_error() => {
                let failure = self.failure.get_or_init(|| {
                    crate::SharedError::fanout(
                        crate::proxy::NodeFailure(conn.clone().into()).into(),
                    )
                });
                io::Error::new(io::ErrorKind::ConnectionReset, failure.clone())
            }
            _ => io::Error::new(io::ErrorKind::ConnectionReset, error),
        }
    }
    pub(super) fn stopped(&self) -> io::Error {
        self.failure.get().map_or_else(
            || io::Error::new(io::ErrorKind::BrokenPipe, "XHTTP carrier closed"),
            |error| io::Error::new(io::ErrorKind::ConnectionReset, error.clone()),
        )
    }
    fn note_committed_request(&self) {
        let used = self.total_requests.fetch_add(1, Ordering::AcqRel) + 1;
        if self.max_total_requests.is_some_and(|cap| used >= cap) {
            self.begin_drain();
        }
    }
    pub(super) async fn request(
        self: Arc<Self>,
        permit: RequestOwner,
        request: &mut Option<http::Request<()>>,
        end: bool,
    ) -> Result<Request, OpenError> {
        if self.state() != SessionState::Active || !self.has_total_budget() {
            return Err(OpenError::Draining(self.stopped().into()));
        }
        match &self.sender {
            CarrierSender::H2(sender) => {
                let mut sender = sender.lock().clone();
                if let Err(error) = poll_fn(|cx| sender.poll_ready(cx)).await {
                    return Err(OpenError::Draining(self.error(error).into()));
                }
                if self.state() != SessionState::Active || !self.has_total_budget() {
                    return Err(OpenError::Draining(self.stopped().into()));
                }
                if !self.reservation_fits(sender.current_max_send_streams()) {
                    return Err(OpenError::Draining(anyhow::Error::new(
                        crate::proxy::PacketRejection::Capacity,
                    )));
                }
                crate::runtime::start_scoped_dial();
                self.progress.flushed.store(false, Ordering::Release);
                // Once h2 accepts HEADERS we never authorize SessionPool to replay this request.
                let (response, send) = sender
                    .send_request(
                        request
                            .take()
                            .expect("request is consumed only once after admission"),
                        end,
                    )
                    .map_err(|error| OpenError::Refused(self.error(error).into()))?;
                self.note_committed_request();
                Ok(Request {
                    response: ResponseFutureKind::H2(response),
                    send: SendStreamKind::H2(send),
                    permit,
                    session: self,
                })
            }
            CarrierSender::H1(sender) => {
                let mut sender = sender.lock().await;
                if let Err(error) = sender.ready().await {
                    return Err(OpenError::Draining(self.h1_error(error).into()));
                }
                if self.state() != SessionState::Active || !self.has_total_budget() {
                    return Err(OpenError::Draining(self.stopped().into()));
                }
                let mut req = request
                    .take()
                    .expect("request is consumed only once after admission");
                rewrite_h1_request(&mut req);
                let (tx, rx) = mpsc::channel(32);
                let h1_send = H1SendStream {
                    tx: (!end).then_some(tx),
                    finished: end,
                    session: self.clone(),
                };
                crate::runtime::start_scoped_dial();
                self.progress.flushed.store(false, Ordering::Release);
                let response = Box::pin(sender.send_request(req.map(|_| H1Body { rx })));
                drop(sender);
                self.note_committed_request();
                Ok(Request {
                    response: ResponseFutureKind::H1(response),
                    send: SendStreamKind::H1(h1_send),
                    permit,
                    session: self,
                })
            }
            CarrierSender::H3(sender) => {
                let mut sender = sender.lock().clone();
                if self.state() != SessionState::Active || !self.has_total_budget() {
                    return Err(OpenError::Draining(self.stopped().into()));
                }
                let req = clone_empty_request(
                    request
                        .as_ref()
                        .expect("request is present prior to admission"),
                );
                let stream = match sender.send_request(req).await {
                    Ok(stream) => stream,
                    Err(error) => {
                        let io_err = self.h3_stream_error(error);
                        return Err(OpenError::Draining(io_err.into()));
                    }
                };
                let _ = request.take();
                crate::runtime::start_scoped_dial();
                let (mut send, mut recv) = stream.split();
                if end && let Err(error) = send.finish().await {
                    return Err(OpenError::Refused(self.h3_stream_error(error).into()));
                }
                self.note_committed_request();
                let response = Box::pin(async move {
                    let outcome = recv.recv_response().await;
                    (recv, outcome)
                });
                Ok(Request {
                    response: ResponseFutureKind::H3(response),
                    send: SendStreamKind::H3(H3SendStream {
                        send: Some(send),
                        finished: end,
                        session: self.clone(),
                    }),
                    permit,
                    session: self,
                })
            }
        }
    }
}

fn clone_empty_request(req: &http::Request<()>) -> http::Request<()> {
    let mut cloned = http::Request::new(());
    *cloned.method_mut() = req.method().clone();
    *cloned.uri_mut() = req.uri().clone();
    *cloned.version_mut() = req.version();
    *cloned.headers_mut() = req.headers().clone();
    cloned
}

fn rewrite_h1_request(req: &mut http::Request<()>) {
    if !req.headers().contains_key(http::header::HOST)
        && let Some(authority) = req.uri().authority()
        && let Ok(host) = authority.as_str().parse()
    {
        req.headers_mut().insert(http::header::HOST, host);
    }
    let path_and_query = req
        .uri()
        .path_and_query()
        .cloned()
        .unwrap_or_else(|| http::uri::PathAndQuery::from_static("/"));
    *req.uri_mut() = http::Uri::from(path_and_query);
}

impl ManagedSession for XhttpSession {
    fn active_streams(&self) -> usize {
        self.max_concurrent - self.capacity.available_permits()
    }
    fn has_capacity(&self) -> bool {
        self.active_streams() < self.peer_limit.load(Ordering::Acquire)
    }
    fn is_closed(&self) -> bool {
        self.state() == SessionState::Closed
    }
    fn state(&self) -> SessionState {
        self.terminal_state().session_state()
    }
    fn created_at(&self) -> Instant {
        self.created
    }
    fn idle_since(&self) -> Option<Instant> {
        self.idle.idle_since()
    }
    fn bind_capacity_notify(&self, notify: Arc<Notify>) {
        if let Err(notify) = self.capacity_notify.set(notify) {
            assert!(Arc::ptr_eq(self.capacity_notify.get().unwrap(), &notify));
        }
    }
    fn close(&self) {
        self.state
            .store(TerminalState::Closed as u8, Ordering::Release);
        self.capacity.close();
        if let Some(driver) = self.driver.lock().take() {
            driver.abort();
        }
        self.wake();
    }
    fn begin_drain(&self) {
        let _ = self.state.compare_exchange(
            TerminalState::Active as u8,
            TerminalState::Draining as u8,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        self.wake();
        if self.active_streams() == 0 {
            self.close();
        }
    }
    fn permit_released(&self) {
        let active = self.active_streams();
        self.idle.stream_released(active);
        self.wake();
        if active == 0 && self.state() == SessionState::Draining {
            self.close();
        }
    }
    fn try_reserve(self: &Arc<Self>) -> Option<SessionPermit<Self>> {
        if !self.admits_more() {
            return None;
        }
        let permit = self.capacity.clone().try_acquire_owned().ok()?;
        self.idle.stream_opened();
        let permit = SessionPermit::new(self.clone(), permit);
        if !self.reserved_lane_usable() {
            return None;
        }
        Some(permit)
    }
}
impl Drop for XhttpSession {
    fn drop(&mut self) {
        if let Some(driver) = self.driver.get_mut().take() {
            driver.abort();
        }
    }
}

pub(super) async fn connect(inner: Box<dyn AsyncReadWrite>) -> anyhow::Result<Arc<XhttpSession>> {
    connect_h2_with_settings(inner, CarrierSettings::default()).await
}

pub(super) async fn connect_h2_with_settings(
    inner: Box<dyn AsyncReadWrite>,
    settings: CarrierSettings,
) -> anyhow::Result<Arc<XhttpSession>> {
    let progress = Arc::new(IoProgress::default());
    let (sender, mut connection) = h2::client::Builder::new()
        .enable_push(false)
        // Shared-carrier churn spans many admission windows before reset state expires.
        .max_concurrent_reset_streams(MAX_REQUESTS * 16)
        .max_header_list_size(64 * 1024)
        .max_send_buffer_size(STREAM_WRITE)
        // Before SETTINGS, admit only one request so a GET cannot strand its upload.
        .initial_max_send_streams(1)
        .initial_window_size(RECEIVE_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .handshake(TrackedIo {
            inner,
            progress: progress.clone(),
        })
        .await?;
    let mut ping_pong = settings
        .keep_alive_period
        .and_then(|_| connection.ping_pong());
    let mut ping_timer = settings
        .keep_alive_period
        .map(|period| Box::pin(tokio::time::interval_at(Instant::now() + period, period)));
    let session = Arc::new(XhttpSession {
        state: AtomicU8::new(TerminalState::Active as u8),
        created: Instant::now(),
        idle: IdleClock::new(),
        capacity: Arc::new(Semaphore::new(MAX_REQUESTS)),
        max_concurrent: MAX_REQUESTS,
        peer_limit: AtomicUsize::new(1),
        total_requests: AtomicUsize::new(0),
        max_total_requests: settings.max_requests,
        capacity_notify: OnceLock::new(),
        sender: CarrierSender::H2(Mutex::new(sender)),
        driver: Mutex::new(None),
        failure: OnceLock::new(),
        progress,
    });
    let weak = Arc::downgrade(&session);
    let mut ping_inflight = false;
    let driver = crate::runtime::spawn_owned(async move {
        let result = poll_fn(|cx| {
            let result = Pin::new(&mut connection).poll(cx);
            if let (Some(pp), Some(timer)) = (&mut ping_pong, &mut ping_timer) {
                if ping_inflight {
                    match pp.poll_pong(cx) {
                        Poll::Ready(Ok(_)) => ping_inflight = false,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => {}
                    }
                }
                if timer.as_mut().poll_tick(cx).is_ready() && !ping_inflight {
                    if let Err(error) = pp.send_ping(h2::Ping::opaque()) {
                        return Poll::Ready(Err(error));
                    }
                    ping_inflight = true;
                }
            }
            if let Some(session) = weak.upgrade() {
                if let CarrierSender::H2(sender) = &session.sender {
                    let mut sender = sender.lock();
                    let limit = sender.current_max_send_streams().min(MAX_REQUESTS);
                    if session.peer_limit.swap(limit, Ordering::AcqRel) != limit {
                        session.wake();
                    }
                    if let Poll::Ready(Err(error)) = sender.poll_ready(cx)
                        && error.is_go_away()
                        && error.reason() == Some(h2::Reason::NO_ERROR)
                    {
                        session.begin_drain();
                    }
                }
            }
            result
        })
        .await;
        if let Some(session) = weak.upgrade() {
            finish_driver(
                &session,
                result
                    .err()
                    .map(|e| crate::proxy::NodeFailure(e.into()).into()),
            );
        }
    });
    *session.driver.lock() = driver;
    Ok(session)
}

pub(super) async fn connect_h1_with_settings(
    inner: Box<dyn AsyncReadWrite>,
    settings: CarrierSettings,
) -> anyhow::Result<Arc<XhttpSession>> {
    let progress = Arc::new(IoProgress::default());
    let io = hyper_util::rt::TokioIo::new(TrackedIo {
        inner,
        progress: progress.clone(),
    });
    let (sender, connection) = hyper::client::conn::http1::handshake(io).await?;
    let session = Arc::new(XhttpSession {
        state: AtomicU8::new(TerminalState::Active as u8),
        created: Instant::now(),
        idle: IdleClock::new(),
        capacity: Arc::new(Semaphore::new(1)),
        max_concurrent: 1,
        peer_limit: AtomicUsize::new(1),
        total_requests: AtomicUsize::new(0),
        max_total_requests: settings.max_requests,
        capacity_notify: OnceLock::new(),
        sender: CarrierSender::H1(Arc::new(tokio::sync::Mutex::new(sender))),
        driver: Mutex::new(None),
        failure: OnceLock::new(),
        progress,
    });
    let weak = Arc::downgrade(&session);
    let driver = crate::runtime::spawn_owned(async move {
        let result = connection.await;
        if let Some(session) = weak.upgrade() {
            finish_driver(
                &session,
                result
                    .err()
                    .map(|e| crate::proxy::NodeFailure(e.into()).into()),
            );
        }
    });
    *session.driver.lock() = driver;
    Ok(session)
}

pub(super) async fn connect_h3_with_settings(
    connection: quinn::Connection,
    _endpoint: crate::runtime::RuntimeEndpoint,
    carrier_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    settings: CarrierSettings,
) -> anyhow::Result<Arc<XhttpSession>> {
    let progress = Arc::new(IoProgress::default());
    let quinn_conn = h3_quinn::Connection::new(connection.clone());
    let (mut h3_driver, sender) = h3::client::new(quinn_conn).await?;
    let session = Arc::new(XhttpSession {
        state: AtomicU8::new(TerminalState::Active as u8),
        created: Instant::now(),
        idle: IdleClock::new(),
        capacity: Arc::new(Semaphore::new(MAX_REQUESTS)),
        max_concurrent: MAX_REQUESTS,
        peer_limit: AtomicUsize::new(MAX_REQUESTS),
        total_requests: AtomicUsize::new(0),
        max_total_requests: settings.max_requests,
        capacity_notify: OnceLock::new(),
        sender: CarrierSender::H3(Mutex::new(sender)),
        driver: Mutex::new(None),
        failure: OnceLock::new(),
        progress,
    });
    let weak = Arc::downgrade(&session);
    let driver = crate::runtime::spawn_owned(async move {
        let _keep_endpoint = _endpoint;
        let _keep_permit = carrier_permit;
        let error = poll_fn(|cx| h3_driver.poll_close(cx)).await;
        if let Some(session) = weak.upgrade() {
            let failure =
                (!error.is_h3_no_error()).then(|| crate::proxy::NodeFailure(error.into()).into());
            finish_driver(&session, failure);
        }
    });
    *session.driver.lock() = driver;
    Ok(session)
}

fn finish_driver(session: &XhttpSession, failure: Option<anyhow::Error>) {
    let terminal = match failure {
        Some(error) => {
            session
                .failure
                .get_or_init(|| crate::SharedError::fanout(error));
            TerminalState::Closed
        }
        None => TerminalState::CleanEnd,
    };
    // An explicit pool close wins over a concurrent successful driver end.
    let _ = session
        .state
        .try_update(Ordering::AcqRel, Ordering::Acquire, |state| {
            matches!(
                TerminalState::from_raw(state),
                TerminalState::Active | TerminalState::Draining
            )
            .then_some(terminal as u8)
        });
    session.capacity.close();
    session.wake();
}

pub(super) enum RequestOwner {
    Pool {
        _permit: SessionPermit<XhttpSession>,
    },
    Lane {
        _lane: Arc<UploadLane>,
        _use: tokio::sync::OwnedSemaphorePermit,
    },
}

pub(super) struct Request {
    pub(super) response: ResponseFutureKind,
    pub(super) send: SendStreamKind,
    pub(super) permit: RequestOwner,
    pub(super) session: Arc<XhttpSession>,
}
