use std::io;
use std::pin::Pin;
use std::task::{Poll, ready};

use honk_adapter::constant_time_eq;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::vision_handoff::{
    C2uState, RAW_BUF_SIZE, U2cState, VisionHandoff, build_u2c_frame, complete_handoff,
    finish_c2u_cmd, poll_read_c2u,
};
use super::vision_tls;
use super::{VISION_CMD_CONTINUE, VISION_CMD_DIRECT, VISION_CMD_END, as_fast_tls_mut};

/// XTLS Vision server-side framing:
/// - Client -> Upstream: strips leading 16-byte UUID and Vision padding headers
///   (`command`, `content_len`, `padding_len`) until `END` (1) or `DIRECT` (2),
///   switching the client read half to raw TCP on `DIRECT`.
/// - Upstream -> Client: sends VLESS response `[0, 0]` + 16-byte UUID + Vision
///   frames; when outer TLS 1.3 supports raw offload and inner traffic negotiates
///   TLS 1.3 (`ServerHello` + `ApplicationData`), switches `u2c` via `DIRECT` (2)
///   so a bidirectional `DIRECT` connection hands off to `splice(2)` on Linux.
pub(super) async fn relay_vision<S, U>(
    mut client: S,
    leftover: &[u8],
    mut upstream: U,
    uuid: [u8; 16],
    inbound_name: &str,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + 'static,
    U: AsyncRead + AsyncWrite + Unpin + 'static,
{
    let mut leftover_off = 0usize;
    let mut c2u_direct = false;
    let mut u2c_direct = false;
    let mut u2c_observer = vision_tls::VisionServerObserver::default();
    let mut u2c_tail = Vec::new();
    let mut u2c_tail_off = 0usize;
    let mut c2u = C2uState::NeedUuid {
        buf: [0u8; 16],
        filled: 0,
    };
    let mut u2c = U2cState::ReadFrame { sent_header: false };
    let mut first_buf = [0u8; 8192];
    let mut pad_scratch = [0u8; 4096];
    let mut c2u_content_buf = Vec::new();
    let mut c2u_raw_buf = Vec::new();
    let mut u2c_raw_buf = Vec::new();

    let handoff = tokio::task::coop::unconstrained(std::future::poll_fn(|cx| {
        loop {
            if matches!(c2u, C2uState::Raw { pos, cap, .. } if pos == cap)
                && matches!(u2c, U2cState::Raw { pos, cap, .. } if pos == cap)
            {
                if let C2uState::Raw { need_flush, .. } = &mut c2u
                    && *need_flush
                {
                    ready!(Pin::new(&mut upstream).poll_flush(cx))?;
                    *need_flush = false;
                }
                if let U2cState::Raw { need_flush, .. } = &mut u2c
                    && *need_flush
                {
                    ready!(Pin::new(&mut client).poll_flush(cx))?;
                    *need_flush = false;
                }
                return Poll::Ready(Ok::<VisionHandoff, io::Error>(VisionHandoff::Bidi));
            }
            if matches!(c2u, C2uState::Done)
                && matches!(u2c, U2cState::Raw { pos, cap, .. } if pos == cap)
            {
                if let U2cState::Raw { need_flush, .. } = &mut u2c
                    && *need_flush
                {
                    ready!(Pin::new(&mut client).poll_flush(cx))?;
                    *need_flush = false;
                }
                return Poll::Ready(Ok(VisionHandoff::U2cOnly));
            }
            if matches!(u2c, U2cState::Done)
                && matches!(c2u, C2uState::Raw { pos, cap, .. } if pos == cap)
            {
                if let C2uState::Raw { need_flush, .. } = &mut c2u
                    && *need_flush
                {
                    ready!(Pin::new(&mut upstream).poll_flush(cx))?;
                    *need_flush = false;
                }
                return Poll::Ready(Ok(VisionHandoff::C2uOnly));
            }
            if matches!(c2u, C2uState::Done) && matches!(u2c, U2cState::Done) {
                return Poll::Ready(Ok(VisionHandoff::Done));
            }

            // Step u2c until it waits on I/O or reaches handoff/Done.
            let mut u2c_pending = false;
            loop {
                match &mut u2c {
                    U2cState::ReadFrame { sent_header } => {
                        let sent_header = *sent_header;
                        let direct_capable =
                            as_fast_tls_mut(&mut client).is_some_and(|tls| tls.can_direct_tcp());
                        if u2c_tail_off < u2c_tail.len() {
                            let plan = u2c_observer.plan(&u2c_tail[u2c_tail_off..], direct_capable);
                            let frame = build_u2c_frame(
                                sent_header,
                                &uuid,
                                plan.cmd,
                                &u2c_tail[u2c_tail_off..u2c_tail_off + plan.take],
                            );
                            u2c_tail_off += plan.take;
                            if u2c_tail_off == u2c_tail.len() {
                                u2c_tail.clear();
                                u2c_tail_off = 0;
                            }
                            u2c = U2cState::WriteFrame {
                                frame,
                                pos: 0,
                                eof_after: false,
                                cmd: plan.cmd,
                            };
                        } else {
                            let mut rb = ReadBuf::new(&mut first_buf);
                            match Pin::new(&mut upstream).poll_read(cx, &mut rb) {
                                Poll::Pending => {
                                    u2c_pending = true;
                                    break;
                                }
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Ready(Ok(())) => {
                                    let n = rb.filled().len();
                                    if n == 0 {
                                        let frame = build_u2c_frame(
                                            sent_header,
                                            &uuid,
                                            VISION_CMD_END,
                                            &[],
                                        );
                                        u2c = U2cState::WriteFrame {
                                            frame,
                                            pos: 0,
                                            eof_after: true,
                                            cmd: VISION_CMD_END,
                                        };
                                    } else {
                                        let plan =
                                            u2c_observer.plan(&first_buf[..n], direct_capable);
                                        let frame = build_u2c_frame(
                                            sent_header,
                                            &uuid,
                                            plan.cmd,
                                            &first_buf[..plan.take],
                                        );
                                        if plan.take < n {
                                            u2c_tail.extend_from_slice(&first_buf[plan.take..n]);
                                            u2c_tail_off = 0;
                                        }
                                        u2c = U2cState::WriteFrame {
                                            frame,
                                            pos: 0,
                                            eof_after: false,
                                            cmd: plan.cmd,
                                        };
                                    }
                                }
                            }
                        }
                    }
                    U2cState::WriteFrame {
                        frame,
                        pos,
                        eof_after,
                        cmd,
                    } => {
                        while *pos < frame.len() {
                            match Pin::new(&mut client).poll_write(cx, &frame[*pos..]) {
                                Poll::Pending => {
                                    u2c_pending = true;
                                    break;
                                }
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::WriteZero,
                                        "vision first response write returned 0",
                                    )));
                                }
                                Poll::Ready(Ok(w)) => *pos += w,
                            }
                        }
                        if u2c_pending {
                            break;
                        }
                        u2c = U2cState::FlushFrame {
                            eof_after: *eof_after,
                            cmd: *cmd,
                        };
                    }
                    U2cState::FlushFrame { eof_after, cmd } => {
                        match Pin::new(&mut client).poll_flush(cx) {
                            Poll::Pending => {
                                u2c_pending = true;
                                break;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let eof_after = *eof_after;
                                let cmd = *cmd;
                                if cmd == VISION_CMD_DIRECT {
                                    let ok = as_fast_tls_mut(&mut client)
                                        .is_some_and(|tls| tls.enable_direct_tx());
                                    if !ok {
                                        return Poll::Ready(Err(io::Error::other(
                                            "vision u2c failed to switch outer TLS write to direct",
                                        )));
                                    }
                                    u2c_direct = true;
                                }
                                if eof_after {
                                    u2c = U2cState::ShutdownClient;
                                } else if cmd == VISION_CMD_CONTINUE {
                                    u2c = U2cState::ReadFrame { sent_header: true };
                                } else if u2c_tail_off < u2c_tail.len() {
                                    let rem = u2c_tail.len() - u2c_tail_off;
                                    let mut buf = std::mem::take(&mut u2c_tail);
                                    buf.copy_within(u2c_tail_off.., 0);
                                    buf.truncate(rem);
                                    u2c_tail_off = 0;
                                    u2c = U2cState::Raw {
                                        buf,
                                        pos: 0,
                                        cap: rem,
                                        need_flush: false,
                                    };
                                } else {
                                    let mut buf = std::mem::take(&mut u2c_raw_buf);
                                    let can_handoff = matches!(
                                        c2u,
                                        C2uState::Raw { pos, cap, .. } if pos == cap
                                    ) || matches!(c2u, C2uState::Done);
                                    if !can_handoff && buf.len() < RAW_BUF_SIZE {
                                        buf.resize(RAW_BUF_SIZE, 0);
                                    }
                                    u2c = U2cState::Raw {
                                        buf,
                                        pos: 0,
                                        cap: 0,
                                        need_flush: false,
                                    };
                                    if can_handoff {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    U2cState::Raw {
                        buf,
                        pos,
                        cap,
                        need_flush,
                    } => {
                        while *pos < *cap {
                            match Pin::new(&mut client).poll_write(cx, &buf[*pos..*cap]) {
                                Poll::Pending => {
                                    u2c_pending = true;
                                    break;
                                }
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::WriteZero,
                                        "vision raw client write returned 0",
                                    )));
                                }
                                Poll::Ready(Ok(w)) => {
                                    *pos += w;
                                    *need_flush = true;
                                }
                            }
                        }
                        if u2c_pending {
                            break;
                        }
                        if matches!(c2u, C2uState::Raw { pos: cp, cap: cc, .. } if cp == cc)
                            || matches!(c2u, C2uState::Done)
                        {
                            if *need_flush {
                                match Pin::new(&mut client).poll_flush(cx) {
                                    Poll::Pending => {
                                        u2c_pending = true;
                                        break;
                                    }
                                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                    Poll::Ready(Ok(())) => *need_flush = false,
                                }
                            }
                            u2c_raw_buf = std::mem::take(buf);
                            break;
                        }
                        if buf.len() < RAW_BUF_SIZE {
                            buf.resize(RAW_BUF_SIZE, 0);
                        }
                        let mut rb = ReadBuf::new(buf);
                        match Pin::new(&mut upstream).poll_read(cx, &mut rb) {
                            Poll::Pending => {
                                if *need_flush && Pin::new(&mut client).poll_flush(cx)?.is_ready() {
                                    *need_flush = false;
                                }
                                u2c_pending = true;
                                break;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    u2c_raw_buf = std::mem::take(buf);
                                    u2c = U2cState::ShutdownClient;
                                } else {
                                    *pos = 0;
                                    *cap = n;
                                }
                            }
                        }
                    }
                    U2cState::ShutdownClient => match Pin::new(&mut client).poll_shutdown(cx) {
                        Poll::Pending => {
                            u2c_pending = true;
                            break;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            u2c = U2cState::Done;
                            break;
                        }
                    },
                    U2cState::Done => break,
                }
            }

            // Re-check handoff immediately if u2c just reached Raw/Done.
            if matches!(c2u, C2uState::Raw { pos, cap, .. } if pos == cap)
                && matches!(u2c, U2cState::Raw { pos, cap, .. } if pos == cap)
            {
                continue;
            }
            if matches!(c2u, C2uState::Done)
                && (matches!(u2c, U2cState::Raw { pos, cap, .. } if pos == cap)
                    || matches!(u2c, U2cState::Done))
            {
                continue;
            }

            // Step c2u until it waits on I/O or triggers handoff.
            let mut c2u_pending = false;
            loop {
                match &mut c2u {
                    C2uState::NeedUuid { buf, filled } => {
                        let mut eof = false;
                        while *filled < 16 {
                            match poll_read_c2u(
                                leftover,
                                &mut leftover_off,
                                &mut client,
                                cx,
                                &mut buf[*filled..],
                            ) {
                                Poll::Pending => {
                                    c2u_pending = true;
                                    break;
                                }
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Ready(Ok(0)) => {
                                    eof = true;
                                    break;
                                }
                                Poll::Ready(Ok(n)) => *filled += n,
                            }
                        }
                        if c2u_pending {
                            break;
                        }
                        if eof {
                            c2u = C2uState::Done;
                            break;
                        }
                        if constant_time_eq(buf, &uuid) {
                            c2u = C2uState::NeedHdr {
                                buf: [0u8; 5],
                                filled: 0,
                            };
                        } else {
                            c2u = C2uState::ForwardRawPrefix { buf: *buf, pos: 0 };
                        }
                    }
                    C2uState::ForwardRawPrefix { buf, pos } => {
                        while *pos < buf.len() {
                            match Pin::new(&mut upstream).poll_write(cx, &buf[*pos..]) {
                                Poll::Pending => {
                                    c2u_pending = true;
                                    break;
                                }
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::WriteZero,
                                        "vision fallback write returned 0",
                                    )));
                                }
                                Poll::Ready(Ok(w)) => *pos += w,
                            }
                        }
                        if c2u_pending {
                            break;
                        }
                        c2u = C2uState::FlushLeftover;
                    }
                    C2uState::NeedHdr { buf, filled } => {
                        let mut eof = false;
                        while *filled < 5 {
                            match poll_read_c2u(
                                leftover,
                                &mut leftover_off,
                                &mut client,
                                cx,
                                &mut buf[*filled..],
                            ) {
                                Poll::Pending => {
                                    c2u_pending = true;
                                    break;
                                }
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Ready(Ok(0)) => {
                                    eof = true;
                                    break;
                                }
                                Poll::Ready(Ok(n)) => *filled += n,
                            }
                        }
                        if c2u_pending {
                            break;
                        }
                        if eof {
                            c2u = C2uState::Done;
                            break;
                        }
                        let cmd = buf[0];
                        let content_len = u16::from_be_bytes([buf[1], buf[2]]) as usize;
                        let pad_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
                        if content_len > 0 {
                            let mut content = std::mem::take(&mut c2u_content_buf);
                            content.resize(content_len, 0);
                            c2u = C2uState::ForwardContent {
                                buf: content,
                                filled: 0,
                                total: content_len,
                                written: 0,
                                cmd,
                                pad_len,
                            };
                        } else if pad_len > 0 {
                            c2u = C2uState::SkipPad { rem: pad_len, cmd };
                        } else {
                            c2u = finish_c2u_cmd(cmd, &mut client, &mut c2u_direct)?;
                        }
                    }
                    C2uState::ForwardContent {
                        buf,
                        filled,
                        total,
                        written,
                        cmd,
                        pad_len,
                    } => {
                        while *filled < *total {
                            match poll_read_c2u(
                                leftover,
                                &mut leftover_off,
                                &mut client,
                                cx,
                                &mut buf[*filled..*total],
                            ) {
                                Poll::Pending => {
                                    c2u_pending = true;
                                    break;
                                }
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(io::Error::from(
                                        io::ErrorKind::UnexpectedEof,
                                    )));
                                }
                                Poll::Ready(Ok(n)) => *filled += n,
                            }
                        }
                        if c2u_pending {
                            break;
                        }
                        while *written < *total {
                            match Pin::new(&mut upstream).poll_write(cx, &buf[*written..*total]) {
                                Poll::Pending => {
                                    c2u_pending = true;
                                    break;
                                }
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::WriteZero,
                                        "vision content write returned 0",
                                    )));
                                }
                                Poll::Ready(Ok(w)) => *written += w,
                            }
                        }
                        if c2u_pending {
                            break;
                        }
                        let cmd = *cmd;
                        let pad_len = *pad_len;
                        c2u_content_buf = std::mem::take(buf);
                        if pad_len > 0 {
                            c2u = C2uState::SkipPad { rem: pad_len, cmd };
                        } else {
                            c2u = finish_c2u_cmd(cmd, &mut client, &mut c2u_direct)?;
                        }
                    }
                    C2uState::SkipPad { rem, cmd } => {
                        while *rem > 0 {
                            let take = (*rem).min(pad_scratch.len());
                            match poll_read_c2u(
                                leftover,
                                &mut leftover_off,
                                &mut client,
                                cx,
                                &mut pad_scratch[..take],
                            ) {
                                Poll::Pending => {
                                    c2u_pending = true;
                                    break;
                                }
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(io::Error::from(
                                        io::ErrorKind::UnexpectedEof,
                                    )));
                                }
                                Poll::Ready(Ok(n)) => *rem -= n,
                            }
                        }
                        if c2u_pending {
                            break;
                        }
                        c2u = finish_c2u_cmd(*cmd, &mut client, &mut c2u_direct)?;
                    }
                    C2uState::FlushLeftover => {
                        let mut need_flush = false;
                        while leftover_off < leftover.len() {
                            match Pin::new(&mut upstream).poll_write(cx, &leftover[leftover_off..])
                            {
                                Poll::Pending => {
                                    c2u_pending = true;
                                    break;
                                }
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::WriteZero,
                                        "vision leftover write returned 0",
                                    )));
                                }
                                Poll::Ready(Ok(w)) => {
                                    leftover_off += w;
                                    need_flush = true;
                                }
                            }
                        }
                        if c2u_pending {
                            break;
                        }
                        let mut buf = std::mem::take(&mut c2u_raw_buf);
                        let can_handoff = matches!(
                            u2c,
                            U2cState::Raw { pos, cap, .. } if pos == cap
                        ) || matches!(u2c, U2cState::Done);
                        if !can_handoff && buf.len() < RAW_BUF_SIZE {
                            buf.resize(RAW_BUF_SIZE, 0);
                        }
                        c2u = C2uState::Raw {
                            buf,
                            pos: 0,
                            cap: 0,
                            need_flush,
                        };
                        if can_handoff {
                            break;
                        }
                    }
                    C2uState::Raw {
                        buf,
                        pos,
                        cap,
                        need_flush,
                    } => {
                        while *pos < *cap {
                            match Pin::new(&mut upstream).poll_write(cx, &buf[*pos..*cap]) {
                                Poll::Pending => {
                                    c2u_pending = true;
                                    break;
                                }
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::WriteZero,
                                        "vision raw write returned 0",
                                    )));
                                }
                                Poll::Ready(Ok(w)) => {
                                    *pos += w;
                                    *need_flush = true;
                                }
                            }
                        }
                        if c2u_pending {
                            break;
                        }
                        if matches!(u2c, U2cState::Raw { pos: up, cap: uc, .. } if up == uc)
                            || matches!(u2c, U2cState::Done)
                        {
                            c2u_raw_buf = std::mem::take(buf);
                            break;
                        }
                        if buf.len() < RAW_BUF_SIZE {
                            buf.resize(RAW_BUF_SIZE, 0);
                        }
                        let mut rb = ReadBuf::new(buf);
                        match Pin::new(&mut client).poll_read(cx, &mut rb) {
                            Poll::Pending => {
                                if *need_flush && Pin::new(&mut upstream).poll_flush(cx)?.is_ready()
                                {
                                    *need_flush = false;
                                }
                                c2u_pending = true;
                                break;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    c2u_raw_buf = std::mem::take(buf);
                                    c2u = C2uState::Shutdown;
                                } else {
                                    *pos = 0;
                                    *cap = n;
                                }
                            }
                        }
                    }
                    C2uState::Shutdown => match Pin::new(&mut upstream).poll_shutdown(cx) {
                        Poll::Pending => {
                            c2u_pending = true;
                            break;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            c2u = C2uState::Done;
                            break;
                        }
                    },
                    C2uState::Done => break,
                }
            }

            let ready_for_handoff = (matches!(c2u, C2uState::Raw { pos, cap, .. } if pos == cap)
                && (matches!(u2c, U2cState::Raw { pos, cap, .. } if pos == cap)
                    || matches!(u2c, U2cState::Done)))
                || (matches!(c2u, C2uState::Done)
                    && (matches!(u2c, U2cState::Raw { pos, cap, .. } if pos == cap)
                        || matches!(u2c, U2cState::Done)));
            if ready_for_handoff {
                continue;
            }
            let u2c_stalled = u2c_pending || matches!(u2c, U2cState::Done);
            let c2u_stalled = c2u_pending || matches!(c2u, C2uState::Done);
            if u2c_stalled && c2u_stalled {
                return Poll::Pending;
            }
        }
    }))
    .await;
    // The handoff copies allocate their own buffers; free the Vision ones for the connection's remaining life.
    drop((
        c2u,
        u2c,
        c2u_content_buf,
        c2u_raw_buf,
        u2c_raw_buf,
        u2c_tail,
    ));

    complete_handoff(
        handoff,
        client,
        upstream,
        c2u_direct,
        u2c_direct,
        inbound_name,
    )
    .await
}
