//! Minimal `clsact` / `cls_bpf` rtnetlink helpers for kernels without TCX.

use super::*;
use aya_obj::generated::{
    TC_H_CLSACT, TC_H_INGRESS, TC_H_MAJ_MASK, TC_H_MIN_EGRESS, TC_H_MIN_INGRESS, TC_H_MIN_MASK,
    TC_H_UNSPEC, TCA_BPF_FD, TCA_BPF_FLAG_ACT_DIRECT, TCA_BPF_FLAGS, TCA_BPF_ID, TCA_BPF_NAME,
    TCA_KIND, TCA_OPTIONS,
};
use std::mem::size_of;
use std::os::fd::RawFd;

const RTM_NEWQDISC: u16 = 36;
const RTM_NEWTFILTER: u16 = 44;
const RTM_DELTFILTER: u16 = 45;
const RTM_GETTFILTER: u16 = 46;

const NLA_F_NESTED: u16 = libc::NLA_F_NESTED as u16;
const CLS_BPF_MAX_NAME_LEN: usize = 256;

#[repr(C)]
#[derive(Clone, Copy)]
struct TcMsg {
    tcm_family: u8,
    tcm_pad1: u8,
    tcm_pad2: u16,
    tcm_ifindex: i32,
    tcm_handle: u32,
    tcm_parent: u32,
    tcm_info: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClsBpfFilter {
    pub handle: u32,
    pub priority: u16,
    pub prog_id: u32,
    pub name: String,
}

const fn tc_handle_make(maj: u32, min: u32) -> u32 {
    (maj & TC_H_MAJ_MASK) | (min & TC_H_MIN_MASK)
}

const fn tc_parent(ingress: bool) -> u32 {
    tc_handle_make(
        TC_H_CLSACT,
        if ingress {
            TC_H_MIN_INGRESS
        } else {
            TC_H_MIN_EGRESS
        },
    )
}

const fn tc_info(priority: u16) -> u32 {
    tc_handle_make(
        (priority as u32) << 16,
        (libc::ETH_P_ALL as u16).to_be() as u32,
    )
}

impl NlSock {
    /// Ensure a `clsact` qdisc exists on `ifindex` without touching any existing filters.
    pub(crate) fn tc_ensure_clsact(&mut self, ifindex: u32) -> io::Result<()> {
        let header = TcMsg {
            tcm_family: libc::AF_UNSPEC as u8,
            tcm_pad1: 0,
            tcm_pad2: 0,
            tcm_ifindex: ifindex as i32,
            tcm_handle: tc_handle_make(TC_H_CLSACT, TC_H_UNSPEC),
            tcm_parent: tc_handle_make(TC_H_CLSACT, TC_H_INGRESS),
            tcm_info: 0,
        };
        let attrs = [(TCA_KIND as u16, Attr::Str("clsact".to_owned()))];
        match self.request(
            RTM_NEWQDISC,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
            pod_bytes(&header),
            &attrs,
        ) {
            Ok(()) => Ok(()),
            Err(error) if error.raw_os_error() == Some(libc::EEXIST) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Create (`create=true`) or replace in place (`create=false`) a direct-action `cls_bpf`
    /// filter at `(ifindex, ingress/egress, priority, handle)`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn tc_attach_bpf(
        &mut self,
        ifindex: u32,
        ingress: bool,
        prog_fd: RawFd,
        name: &str,
        priority: u16,
        handle: u32,
        create: bool,
    ) -> io::Result<()> {
        if name.is_empty() || name.len() > CLS_BPF_MAX_NAME_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid cls_bpf filter name length",
            ));
        }
        let header = TcMsg {
            tcm_family: libc::AF_UNSPEC as u8,
            tcm_pad1: 0,
            tcm_pad2: 0,
            tcm_ifindex: ifindex as i32,
            tcm_handle: handle,
            tcm_parent: tc_parent(ingress),
            tcm_info: tc_info(priority),
        };
        let flags = NLM_F_REQUEST | NLM_F_ACK | if create { NLM_F_CREATE | NLM_F_EXCL } else { 0 };
        let attrs = [
            (TCA_KIND as u16, Attr::Str("bpf".to_owned())),
            (
                (TCA_OPTIONS as u16) | NLA_F_NESTED,
                Attr::Nested(vec![
                    (TCA_BPF_FD as u16, Attr::U32(prog_fd as u32)),
                    (TCA_BPF_NAME as u16, Attr::Str(name.to_owned())),
                    (TCA_BPF_FLAGS as u16, Attr::U32(TCA_BPF_FLAG_ACT_DIRECT)),
                ]),
            ),
        ];
        self.request(RTM_NEWTFILTER, flags, pod_bytes(&header), &attrs)
    }

    /// Delete one `cls_bpf` filter identified by `(ifindex, ingress/egress, priority, handle)`.
    pub(crate) fn tc_del_bpf(
        &mut self,
        ifindex: u32,
        ingress: bool,
        priority: u16,
        handle: u32,
    ) -> io::Result<()> {
        let header = TcMsg {
            tcm_family: libc::AF_UNSPEC as u8,
            tcm_pad1: 0,
            tcm_pad2: 0,
            tcm_ifindex: ifindex as i32,
            tcm_handle: handle,
            tcm_parent: tc_parent(ingress),
            tcm_info: tc_info(priority),
        };
        self.request(
            RTM_DELTFILTER,
            NLM_F_REQUEST | NLM_F_ACK,
            pod_bytes(&header),
            &[],
        )
    }

    /// Dump all `cls_bpf` filters attached to `(ifindex, ingress/egress)`.
    pub(crate) fn tc_dump_bpf_filters(
        &mut self,
        ifindex: u32,
        ingress: bool,
    ) -> io::Result<Vec<ClsBpfFilter>> {
        self.seq += 1;
        let seq = self.seq;
        let parent = tc_parent(ingress);
        let header = TcMsg {
            tcm_family: libc::AF_UNSPEC as u8,
            tcm_pad1: 0,
            tcm_pad2: 0,
            tcm_ifindex: ifindex as i32,
            tcm_handle: 0,
            tcm_parent: parent,
            tcm_info: 0,
        };
        let mut buf = Vec::with_capacity(48);
        buf.extend_from_slice(&[0u8; 4]);
        buf.extend_from_slice(&RTM_GETTFILTER.to_ne_bytes());
        buf.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
        buf.extend_from_slice(&seq.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes());
        buf.extend_from_slice(pod_bytes(&header));
        let len = buf.len() as u32;
        buf[0..4].copy_from_slice(&len.to_ne_bytes());
        self.send_datagram(&buf)?;

        let mut resp = vec![0u8; 8192];
        let mut filters = Vec::new();
        loop {
            let n = self.recv_one(&mut resp)?;
            match parse_tfilter_datagram(&resp[..n], seq, ifindex as i32, parent, &mut filters) {
                Ok(true) => return Ok(filters),
                Ok(false) => {}
                Err(error) if error.raw_os_error() == Some(libc::ENOENT) => {
                    return Ok(Vec::new());
                }
                Err(error) => return Err(error),
            }
        }
    }
}

pub(crate) fn dump_cls_bpf_filters(ifindex: u32, ingress: bool) -> io::Result<Vec<ClsBpfFilter>> {
    for attempt in 0..3 {
        match NlSock::new()?.tc_dump_bpf_filters(ifindex, ingress) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted && attempt < 2 => continue,
            other => return other,
        }
    }
    unreachable!("loop always returns within 3 attempts")
}

/// Name prefix of every `cls_bpf` filter honk attaches.
pub(crate) const HONK_FILTER_PREFIX: &str = "honk_";

/// Delete the filter at `(priority, handle)` only while it is still a honk
/// filter, so a handle reused by someone else is left alone. The program is
/// not compared: an in-place replace swaps it under the same handle.
/// Returns whether it deleted.
// shortcut: dump-then-delete leaves a microsecond window; upgrade to TCA_COOKIE ownership if filters churn.
pub(crate) fn tc_del_owned_bpf(
    ifindex: u32,
    ingress: bool,
    priority: u16,
    handle: u32,
) -> io::Result<bool> {
    let owned = dump_cls_bpf_filters(ifindex, ingress)?.iter().any(|f| {
        f.handle == handle && f.priority == priority && f.name.starts_with(HONK_FILTER_PREFIX)
    });
    if owned {
        NlSock::new()?.tc_del_bpf(ifindex, ingress, priority, handle)?;
    }
    Ok(owned)
}

/// Delete filters at `priority` whose name starts with `prefix`; returns how many.
pub(crate) fn tc_del_named_bpf(
    ifindex: u32,
    ingress: bool,
    priority: u16,
    prefix: &str,
) -> io::Result<usize> {
    let stale: Vec<_> = dump_cls_bpf_filters(ifindex, ingress)?
        .into_iter()
        .filter(|f| f.priority == priority && f.name.starts_with(prefix))
        .collect();
    let mut nl = NlSock::new()?;
    for filter in &stale {
        nl.tc_del_bpf(ifindex, ingress, priority, filter.handle)?;
    }
    Ok(stale.len())
}

fn parse_tfilter_datagram(
    buf: &[u8],
    seq: u32,
    expected_ifindex: i32,
    expected_parent: u32,
    filters: &mut Vec<ClsBpfFilter>,
) -> io::Result<bool> {
    let mut off = 0usize;
    while off + 16 <= buf.len() {
        let hlen = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
        if hlen < 16 || off + hlen > buf.len() {
            return Err(invalid_data("malformed netlink message header"));
        }
        let htype = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
        let hflags = u16::from_ne_bytes(buf[off + 6..off + 8].try_into().unwrap());
        let hseq = u32::from_ne_bytes(buf[off + 8..off + 12].try_into().unwrap());
        if hseq != seq {
            break;
        }
        if hflags & NLM_F_DUMP_INTR != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "tfilter dump interrupted by table change",
            ));
        }
        match htype {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => {
                if hlen < 20 {
                    return Err(invalid_data("short NLMSG_ERROR"));
                }
                let err = i32::from_ne_bytes(buf[off + 16..off + 20].try_into().unwrap());
                return Err(io::Error::from_raw_os_error(-err));
            }
            RTM_NEWTFILTER => {
                if let Some(filter) = parse_tfilter(
                    &buf[off + 16..off + hlen],
                    expected_ifindex,
                    expected_parent,
                )? {
                    filters.push(filter);
                }
            }
            _ => {}
        }
        off += align(hlen);
    }
    Ok(false)
}

fn parse_tfilter(
    msg: &[u8],
    expected_ifindex: i32,
    expected_parent: u32,
) -> io::Result<Option<ClsBpfFilter>> {
    if msg.len() < size_of::<TcMsg>() {
        return Err(invalid_data("truncated tcmsg"));
    }
    let ifindex = i32::from_ne_bytes(msg[4..8].try_into().unwrap());
    let handle = u32::from_ne_bytes(msg[8..12].try_into().unwrap());
    let parent = u32::from_ne_bytes(msg[12..16].try_into().unwrap());
    let info = u32::from_ne_bytes(msg[16..20].try_into().unwrap());
    if ifindex != expected_ifindex || parent != expected_parent {
        return Ok(None);
    }
    let priority = ((info & TC_H_MAJ_MASK) >> 16) as u16;

    let mut is_bpf = false;
    let mut prog_id = None;
    let mut name = String::new();
    for_each_attr(&msg[size_of::<TcMsg>()..], |ty, payload| {
        if ty == TCA_KIND as u16 {
            let end = payload
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(payload.len());
            is_bpf = &payload[..end] == b"bpf";
        } else if ty == TCA_OPTIONS as u16 {
            for_each_attr(payload, |opt_ty, opt_payload| {
                if opt_ty == TCA_BPF_ID as u16 && opt_payload.len() == 4 {
                    prog_id = Some(u32::from_ne_bytes(opt_payload.try_into().unwrap()));
                } else if opt_ty == TCA_BPF_NAME as u16 {
                    let end = opt_payload
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(opt_payload.len());
                    name = String::from_utf8_lossy(&opt_payload[..end]).into_owned();
                }
                Ok(())
            })?;
        }
        Ok(())
    })?;

    if !is_bpf {
        return Ok(None);
    }
    let Some(prog_id) = prog_id else {
        return Ok(None);
    };
    Ok(Some(ClsBpfFilter {
        handle,
        priority,
        prog_id,
        name,
    }))
}
