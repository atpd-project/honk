use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{
    Prepared, Role,
    codec::{Decoder, Encoder},
};
use crate::proxy::AsyncReadWrite;

const WIRE_CAPACITY: usize = 32 * 1024;
const READ_BUDGET: usize = 64 * 1024;

struct Failure {
    kind: io::ErrorKind,
    message: String,
}

impl Failure {
    fn new(error: io::Error) -> Self {
        Self {
            kind: error.kind(),
            message: error.to_string(),
        }
    }

    fn error(&self) -> io::Error {
        io::Error::new(self.kind, self.message.clone())
    }
}

/// Outermost Sudoku byte-masking wrapper over TCP/stream carriers.
pub(crate) struct SudokuStream {
    inner: Box<dyn AsyncReadWrite>,
    encoder: Encoder,
    decoder: Decoder,
    read_wire: Box<[u8]>,
    read_start: usize,
    read_end: usize,
    read_error: Option<Failure>,
    eof: bool,
    write_wire: Box<[u8]>,
    write_start: usize,
    write_end: usize,
    write_error: Option<Failure>,
    shutdown: bool,
}

impl std::fmt::Debug for SudokuStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SudokuStream").finish_non_exhaustive()
    }
}

impl SudokuStream {
    pub fn new(inner: Box<dyn AsyncReadWrite>, config: Arc<Prepared>, role: Role) -> Self {
        Self {
            inner,
            encoder: Encoder::new(config.clone(), role),
            decoder: Decoder::new(config, role),
            read_wire: vec![0; WIRE_CAPACITY].into_boxed_slice(),
            read_start: 0,
            read_end: 0,
            read_error: None,
            eof: false,
            write_wire: vec![0; WIRE_CAPACITY].into_boxed_slice(),
            write_start: 0,
            write_end: 0,
            write_error: None,
            shutdown: false,
        }
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(error) = &self.write_error {
            return Poll::Ready(Err(error.error()));
        }
        while self.write_start < self.write_end {
            match ready!(
                Pin::new(&mut self.inner)
                    .poll_write(cx, &self.write_wire[self.write_start..self.write_end])
            ) {
                Ok(0) => {
                    self.write_error = Some(Failure::new(io::ErrorKind::WriteZero.into()));
                    break;
                }
                Ok(n) => self.write_start += n,
                Err(error) => {
                    self.write_error = Some(Failure::new(error));
                    break;
                }
            }
        }
        if let Some(error) = &self.write_error {
            return Poll::Ready(Err(error.error()));
        }
        self.write_start = 0;
        self.write_end = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for SudokuStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let initial = output.filled().len();
        let mut work = 0;
        loop {
            while this.read_start < this.read_end && output.remaining() != 0 && work < READ_BUDGET {
                let end = this.read_end.min(this.read_start + READ_BUDGET - work);
                let input = &this.read_wire[this.read_start..end];
                let capacity = output.remaining().min(input.len());
                let decoded = this
                    .decoder
                    .decode(input, output.initialize_unfilled_to(capacity));
                this.read_start += decoded.consumed;
                work += decoded.consumed;
                output.advance(decoded.written);
                if let Some(error) = decoded.error {
                    this.read_error = Some(Failure::new(error));
                    this.read_start = this.read_end;
                    break;
                }
            }
            if output.filled().len() != initial {
                return Poll::Ready(Ok(()));
            }
            if let Some(error) = &this.read_error {
                return Poll::Ready(Err(error.error()));
            }
            if this.eof {
                if this.decoder.has_incomplete_frame() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated sudoku stream",
                    )));
                }
                return Poll::Ready(Ok(()));
            }
            if work >= READ_BUDGET {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let mut input = ReadBuf::new(&mut this.read_wire);
            match ready!(Pin::new(&mut this.inner).poll_read(cx, &mut input)) {
                Ok(()) => {
                    this.read_end = input.filled().len();
                    this.read_start = 0;
                    if this.read_end == 0 {
                        this.eof = true;
                    }
                }
                Err(error) => this.read_error = Some(Failure::new(error)),
            }
        }
    }
}

impl AsyncWrite for SudokuStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.shutdown {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(this.poll_drain(cx))?;
        let accepted = input.len().min(this.encoder.max_input(WIRE_CAPACITY));
        if accepted == 0 {
            return Poll::Ready(Ok(0));
        }
        this.write_end = this
            .encoder
            .encode(&input[..accepted], &mut this.write_wire);
        let _ = this.poll_drain(cx);
        Poll::Ready(Ok(accepted))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        match ready!(Pin::new(&mut this.inner).poll_flush(cx)) {
            Ok(()) => Poll::Ready(Ok(())),
            Err(error) => Poll::Ready(Err(this.write_error.insert(Failure::new(error)).error())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.shutdown {
            return Poll::Ready(Ok(()));
        }
        ready!(self.as_mut().poll_flush(cx))?;
        ready!(Pin::new(&mut self.inner).poll_shutdown(cx))?;
        self.shutdown = true;
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::super::prepare;
    use super::*;
    use honk_config::node::SudokuMaskOptions;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn truncated_sudoku_stream_returns_unexpected_eof() {
        let opts = SudokuMaskOptions {
            password: "test-key".into(),
            ascii: "prefer_ascii".into(),
            ..Default::default()
        };
        let prepared = prepare(&opts).unwrap();
        let (mut tx, rx) = tokio::io::duplex(256);
        let mut wire = [0u8; 32];
        let n = Encoder::new(Arc::clone(&prepared), Role::Client).encode(b"xy", &mut wire);
        assert!(n >= 4);
        tx.write_all(&wire[..2]).await.unwrap();
        tx.shutdown().await.unwrap();

        let mut decoder = SudokuStream::new(Box::new(rx), prepared, Role::Server);
        let mut out = [0u8; 16];
        let err = decoder.read(&mut out).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }
}
