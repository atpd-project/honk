use super::session::{
    RecvBodyKind, RequestOwner, ResponseFutureKind, SendStreamKind, XhttpSession,
};
use crate::session::ManagedSession;
use bytes::{Buf, Bytes};
use hyper::body::Body as _;
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

pub struct ResponseReader {
    response: Option<ResponseFutureKind>,
    recv: Option<RecvBodyKind>,
    pub session: Arc<XhttpSession>,
    reset: Option<SendStreamKind>,
    pub permit: Option<RequestOwner>,
    error: Option<Arc<io::Error>>,
    eof: bool,
}
impl ResponseReader {
    pub(super) fn new(
        response: ResponseFutureKind,
        session: Arc<XhttpSession>,
        reset: Option<SendStreamKind>,
    ) -> Self {
        Self {
            response: Some(response),
            recv: None,
            session,
            reset,
            permit: None,
            error: None,
            eof: false,
        }
    }
    pub(super) fn poll_headers(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(error) = &self.error {
            return Poll::Ready(Err(clone_error(error)));
        }
        let Some(response_future) = &mut self.response else {
            return Poll::Ready(Ok(()));
        };
        let (status, recv) = match response_future {
            ResponseFutureKind::H2(fut) => match Pin::new(fut).poll(cx) {
                Poll::Pending if self.session.is_closed() => {
                    let error = Arc::new(self.session.stopped());
                    self.error = Some(Arc::clone(&error));
                    return Poll::Ready(Err(clone_error(&error)));
                }
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => {
                    let error = Arc::new(self.session.error(error));
                    self.error = Some(Arc::clone(&error));
                    return Poll::Ready(Err(clone_error(&error)));
                }
                Poll::Ready(Ok(response)) => {
                    (response.status(), RecvBodyKind::H2(response.into_body()))
                }
            },
            ResponseFutureKind::H1(fut) => match fut.as_mut().poll(cx) {
                Poll::Pending if self.session.is_closed() => {
                    let error = Arc::new(self.session.stopped());
                    self.error = Some(Arc::clone(&error));
                    return Poll::Ready(Err(clone_error(&error)));
                }
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => {
                    let error = Arc::new(self.session.h1_error(error));
                    self.error = Some(Arc::clone(&error));
                    return Poll::Ready(Err(clone_error(&error)));
                }
                Poll::Ready(Ok(response)) => {
                    (response.status(), RecvBodyKind::H1(response.into_body()))
                }
            },
            ResponseFutureKind::H3(fut) => match fut.as_mut().poll(cx) {
                Poll::Pending if self.session.is_closed() => {
                    let error = Arc::new(self.session.stopped());
                    self.error = Some(Arc::clone(&error));
                    return Poll::Ready(Err(clone_error(&error)));
                }
                Poll::Pending => return Poll::Pending,
                Poll::Ready((_recv, Err(error))) => {
                    let error = Arc::new(self.session.h3_stream_error(error));
                    self.error = Some(Arc::clone(&error));
                    return Poll::Ready(Err(clone_error(&error)));
                }
                Poll::Ready((recv, Ok(response))) => (response.status(), RecvBodyKind::H3(recv)),
            },
        };
        self.response = None;
        if status != http::StatusCode::OK {
            if matches!(recv, RecvBodyKind::H1(_)) {
                self.session.close();
            }
            let error = Arc::new(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                StatusFailure(status.as_u16()),
            ));
            self.error = Some(Arc::clone(&error));
            return Poll::Ready(Err(clone_error(&error)));
        }
        self.recv = Some(recv);
        Poll::Ready(Ok(()))
    }
    pub(super) fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<Bytes>>> {
        ready!(self.poll_headers(cx))?;
        let recv = self
            .recv
            .as_mut()
            .expect("successful headers supply receive stream");
        loop {
            match recv {
                RecvBodyKind::H2(recv) => match recv.poll_data(cx) {
                    Poll::Ready(Some(Ok(data))) => return Poll::Ready(Ok(Some(data))),
                    Poll::Ready(Some(Err(error))) => {
                        return Poll::Ready(Err(self.session.error(error)));
                    }
                    Poll::Ready(None) => match recv.poll_trailers(cx) {
                        Poll::Ready(Ok(_)) => {
                            self.eof = true;
                            return Poll::Ready(Ok(None));
                        }
                        Poll::Ready(Err(error)) => {
                            return Poll::Ready(Err(self.session.error(error)));
                        }
                        Poll::Pending => return Poll::Pending,
                    },
                    Poll::Pending if self.session.is_closed() => {
                        return Poll::Ready(Err(self.session.stopped()));
                    }
                    Poll::Pending => return Poll::Pending,
                },
                RecvBodyKind::H1(recv) => match Pin::new(recv).poll_frame(cx) {
                    Poll::Ready(Some(Ok(frame))) => {
                        if let Ok(data) = frame.into_data()
                            && !data.is_empty()
                        {
                            return Poll::Ready(Ok(Some(data)));
                        }
                    }
                    Poll::Ready(Some(Err(error))) => {
                        self.session.close();
                        return Poll::Ready(Err(self.session.h1_error(error)));
                    }
                    Poll::Ready(None) => {
                        self.eof = true;
                        return Poll::Ready(Ok(None));
                    }
                    Poll::Pending if self.session.is_closed() => {
                        return Poll::Ready(Err(self.session.stopped()));
                    }
                    Poll::Pending => return Poll::Pending,
                },
                RecvBodyKind::H3(recv) => match recv.poll_recv_data(cx) {
                    Poll::Ready(Ok(Some(mut buf))) => {
                        let data = buf.copy_to_bytes(buf.remaining());
                        if !data.is_empty() {
                            return Poll::Ready(Ok(Some(data)));
                        }
                    }
                    Poll::Ready(Ok(None)) => match recv.poll_recv_trailers(cx) {
                        Poll::Ready(Ok(_)) => {
                            self.eof = true;
                            return Poll::Ready(Ok(None));
                        }
                        Poll::Ready(Err(error)) => {
                            return Poll::Ready(Err(self.session.h3_stream_error(error)));
                        }
                        Poll::Pending => return Poll::Pending,
                    },
                    Poll::Ready(Err(error)) => {
                        return Poll::Ready(Err(self.session.h3_stream_error(error)));
                    }
                    Poll::Pending if self.session.is_closed() => {
                        return Poll::Ready(Err(self.session.stopped()));
                    }
                    Poll::Pending => return Poll::Pending,
                },
            }
        }
    }
    pub(super) fn release(&mut self, bytes: usize) -> io::Result<()> {
        match self.recv.as_mut().unwrap() {
            RecvBodyKind::H2(recv) => recv
                .flow_control()
                .release_capacity(bytes)
                .map_err(|error| self.session.error(error)),
            RecvBodyKind::H1(_) | RecvBodyKind::H3(_) => Ok(()),
        }
    }
}
impl Drop for ResponseReader {
    fn drop(&mut self) {
        if let Some(mut send) = self.reset.take() {
            send.cancel();
        }
        if !self.eof {
            if matches!(self.response, Some(ResponseFutureKind::H1(_)))
                || matches!(self.recv, Some(RecvBodyKind::H1(_)))
            {
                self.session.close();
            } else if let Some(RecvBodyKind::H3(recv)) = &mut self.recv {
                recv.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("XHTTP peer answered HTTP {0}")]
pub struct StatusFailure(pub u16);

#[derive(Debug)]
pub(super) struct RetainedError(Arc<io::Error>);

impl std::fmt::Display for RetainedError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self.0.as_ref(), formatter)
    }
}

impl std::error::Error for RetainedError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        // io::Error::source skips its immediate custom payload. Retaining an
        // Arc<io::Error> alone therefore loses leaf HTTP/H2/packet error types.
        match self.0.get_ref() {
            Some(cause) => Some(cause),
            None => Some(self.0.as_ref()),
        }
    }
}

pub(super) fn clone_error(error: &Arc<io::Error>) -> io::Error {
    io::Error::new(error.kind(), RetainedError(Arc::clone(error)))
}
