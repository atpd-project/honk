//! TC ingress program entry points and helpers.
//!
//! `lan_ingress` intercepts LAN traffic, makes a routing decision, and
//! redirects proxy-bound flows into the isolated `daens` namespace via the
//! `dae0` link. The `sk_lookup` BPF program in `daens` then assigns the
//! packet to the local transparent listener socket.  `dae0_ingress` rewrites
//! replies from that listener back onto the original LAN interface so the
//! three-way handshake can complete without involving host IP forwarding.

mod dae0;
mod redirect;
mod tcp;
mod udp;

pub use redirect::{honk_lan_commit_redirect, honk_lan_publish_redirect, honk_lan_redirect};
pub use tcp::{honk_lan_ingress_tcp, honk_lan_ingress_tcp_cached, honk_lan_ingress_tcp_fresh};
pub use udp::{
    honk_lan_ingress_udp_pre, honk_lan_ingress_udp_publish, honk_lan_ingress_udp_route,
    honk_lan_ingress_udp_stage,
};

use core::{ffi::c_long, mem};

use aya_ebpf::programs::TcContext;
use aya_ebpf_bindings::bindings::__sk_buff;
use honk_ebpf_common::{
    CLASSIFIED_MARK, IpVersionType, L4ProtoType, NFQUEUE_PENDING_MARK, redirect_need::TuplesKey,
};

use crate::{
    action::{TC_ACT_OK, TC_ACT_SHOT, TC_ACT_UNSPEC, Verdict, flatten},
    ctx::{raw_skb, tc_context},
    log_shim::*,
    maps::{PARAM, PKT_SCRATCH_KEY},
    route::OUTBOUND_BLOCK,
    route::OUTBOUND_DIRECT,
    transport::{
        ETH_HLEN, ETH_P_IP, IPPROTO_TCP, IPPROTO_UDP, PARSE_FRAGMENT, PASS_UNSUPPORTED,
        is_vlan_tagged, parse_packet,
    },
};

// Keep parsing, TCP, UDP socket probing, UDP routing, staging and redirect as
// sibling global subprograms so their verifier stack frames stay bounded.
pub(super) const LAN_CONTINUE_TCP: i32 = 0x1_0000;
pub(super) const LAN_CONTINUE_UDP: i32 = 0x1_0001;
pub(super) const LAN_CONTINUE_UDP_ROUTE: i32 = 0x1_0002;
pub(super) const LAN_CONTINUE_UDP_STAGE: i32 = 0x1_0003;
pub(super) const LAN_CONTINUE_REDIRECT: i32 = 0x1_0004;

/// Early-exit `TC_ACT_OK` after tagging the skb with `CLASSIFIED_MARK`, so the
/// second TC pass (bridge master + slave double-attach) short-circuits at
/// the LAN ingress prelude check instead of redoing the full
/// classification.
#[inline(always)]
pub(super) fn pass_through_classified(ctx: &TcContext) -> Verdict {
    ctx.skb
        .set_mark(unsafe { (*raw_skb(ctx)).mark } | CLASSIFIED_MARK);
    Err(TC_ACT_OK)
}

/// # Safety
/// `ctx` must be the TC `__sk_buff` context supplied by the kernel.
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn honk_lan_ingress_prelude(ctx: *mut __sk_buff, is_l2: u32) -> i32 {
    let ctx = tc_context(ctx);
    let link_h_len = if is_l2 != 0 { ETH_HLEN } else { 0 };
    match lan_ingress_prelude_body(&ctx, link_h_len) {
        Ok(a) | Err(a) => a as i32,
    }
}

#[inline(always)]
fn lan_ingress_prelude_body(ctx: &TcContext, link_h_len: u32) -> Verdict {
    let scratch_key: u32 = 0;
    let pkt = match PKT_SCRATCH_KEY.get_ptr_mut(scratch_key) {
        Some(ptr) => unsafe { &mut *ptr },
        None => return Err(TC_ACT_SHOT),
    };
    // Fragment verdict retirement must not observe a previous packet on early exits.
    pkt.is_fragmented = 0;

    if !crate::maps::datapath_ready() {
        return Err(TC_ACT_UNSPEC);
    }
    if is_vlan_tagged(ctx, link_h_len) {
        return Err(TC_ACT_UNSPEC);
    }
    // Bridge master/slave double attachment must not reclassify either an
    // already-final packet or a held packet carrying its unique queue token.
    if unsafe { (*raw_skb(ctx)).mark } & (CLASSIFIED_MARK | NFQUEUE_PENDING_MARK) != 0 {
        return Err(TC_ACT_OK);
    }

    let ret = parse_packet(ctx, link_h_len, pkt);
    if ret != 0 {
        if ret == PARSE_FRAGMENT as c_long && crate::fragment::condemned(pkt) {
            return Err(TC_ACT_SHOT);
        }
        // Non-IP and unsupported-L4 frames carry no classification: leave them
        // unmarked so an upper device (macsec, vlan) still classifies its own
        // frame. `pkt.ethh` is not written on failure; do not read it here.
        if ret == PASS_UNSUPPORTED {
            return Err(TC_ACT_UNSPEC);
        }
        return pass_through_classified(ctx);
    }

    // Broadcast/multicast destinations (DHCP, mDNS, SSDP, LLMNR) must never
    // be routed, marked, or conntracked — pass through immediately.
    if crate::transport::dst_is_special(pkt, link_h_len) {
        return pass_through_classified(ctx);
    }

    if pkt.l4proto == IPPROTO_TCP || pkt.l4proto == IPPROTO_UDP {
        // An originated socket must also survive an explicitly LAN-bound lo.
        let bypass_mark = PARAM.load().dae_socket_mark;
        if bypass_mark != 0 && unsafe { (*raw_skb(ctx)).mark } == bypass_mark {
            return pass_through_classified(ctx);
        }
    }
    // Ordinary UDP combines availability with its cached lookup below.
    if pkt.l4proto != IPPROTO_TCP
        && (pkt.l4proto != IPPROTO_UDP
            || crate::contrack::is_short_lived_udp_traffic(&pkt.tuples.five))
        && crate::contrack::tuple_unavailable(&pkt.tuples.five)
    {
        return Err(TC_ACT_SHOT);
    }

    match pkt.l4proto {
        IPPROTO_TCP => Ok(LAN_CONTINUE_TCP as c_long),
        IPPROTO_UDP => Ok(LAN_CONTINUE_UDP as c_long),
        _ => pass_through_classified(ctx),
    }
}

#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn honk_lan_eval_route(ctx: *mut __sk_buff, flags_packed: u64) -> i32 {
    let tc_ctx = tc_context(ctx);
    let Some(pkt_ptr) = PKT_SCRATCH_KEY.get_ptr_mut(0) else {
        return TC_ACT_SHOT as i32;
    };
    let pkt = unsafe { &mut *pkt_ptr };
    let is_tcp = flags_packed & 1 != 0;
    let is_l2 = flags_packed & 2 != 0;
    let protocol = unsafe { (*raw_skb(&tc_ctx)).protocol as u16 };
    let ip_version = if protocol == ETH_P_IP.to_be() {
        IpVersionType::V4 as u8
    } else {
        IpVersionType::V6 as u8
    };
    let flags = crate::maps::datapath_flags();
    let route_mac = if is_l2 {
        Some(&pkt.ethh.src_addr)
    } else {
        None
    };
    let l4_proto = if is_tcp {
        L4ProtoType::Tcp as u8
    } else {
        L4ProtoType::Udp as u8
    };
    crate::route::build_input(
        &mut pkt.routing_input,
        &pkt.tuples,
        route_mac,
        l4_proto,
        ip_version,
        false,
    );
    let (mut decision, routing_generation) =
        match crate::route::route_lan(&mut pkt.routing_input, flags, &mut pkt.route_witness.output)
        {
            Ok(result) => result,
            Err(_error) => {
                error!(&tc_ctx, target: "honk", "lan_ingress route fail: {}", _error);
                return TC_ACT_SHOT as i32;
            }
        };
    decision.apply_mode_flags(flags, pkt.tuples.five.dst_port);
    let outbound = decision.outbound as u8;
    let mark = decision.mark;
    let must = decision.must as u8;
    let domain_final = decision.domain_final != 0;
    let offload_direct = pkt.tuples.five.dst_port != 53
        && must == 0
        && outbound != OUTBOUND_BLOCK
        && ((flags & honk_ebpf_common::DATAPATH_FLAG_OFFLOAD_ALL != 0)
            || (flags & honk_ebpf_common::DATAPATH_FLAG_OFFLOAD_RULE_DIRECT != 0
                && outbound == OUTBOUND_DIRECT
                && domain_final));
    let meta_outbound = if offload_direct {
        OUTBOUND_DIRECT
    } else {
        decision.handoff_outbound()
    };
    pkt.wan_routing_meta = unsafe {
        crate::contrack::build_routing_meta_with_offload(
            meta_outbound,
            mark,
            must,
            pkt.tuples.dscp,
            offload_direct,
        )
        .raw
    };
    pkt.wan_routing_generation = routing_generation;
    pkt.wan_decision_token = (outbound as u32)
        | ((must as u32) << 8)
        | ((offload_direct as u32) << 16)
        | ((domain_final as u32) << 17);
    pkt.trace_id = 0;
    0
}

#[inline(always)]
fn lan_ingress_dispatch(ctx: *mut __sk_buff, is_l2: u32) -> i32 {
    let verdict = match unsafe { honk_lan_ingress_prelude(ctx, is_l2) } {
        LAN_CONTINUE_TCP => unsafe { honk_lan_ingress_tcp(ctx, is_l2) },
        LAN_CONTINUE_UDP => match unsafe { honk_lan_ingress_udp_pre(ctx) } {
            LAN_CONTINUE_UDP_ROUTE => match unsafe { honk_lan_ingress_udp_route(ctx, is_l2) } {
                LAN_CONTINUE_UDP_STAGE => unsafe { honk_lan_ingress_udp_stage(ctx) },
                other => other,
            },
            other => other,
        },
        other => other,
    };
    if verdict == LAN_CONTINUE_REDIRECT {
        redirect::finish_lan_redirect(ctx)
    } else {
        verdict
    }
}

// #[inline(never)]: shared by wan_ingress_l2/l3. Shallow call chain
// (only parse_packet + conn state update).
#[inline(never)]
fn do_tproxy_wan_ingress(ctx: &TcContext, link_h_len: u32) -> Verdict {
    let scratch_key: u32 = 0;
    let pkt = match PKT_SCRATCH_KEY.get_ptr_mut(scratch_key) {
        Some(ptr) => unsafe { &mut *ptr },
        None => return Err(TC_ACT_SHOT),
    };

    let ret = parse_packet(ctx, link_h_len, pkt);
    if ret != 0 {
        if ret < 0 {
            error!(ctx, target: "honk", "parse_transport error: {}, dropping", ret);
            return Err(TC_ACT_SHOT);
        }
        return Err(TC_ACT_UNSPEC);
    }

    if pkt.l4proto == IPPROTO_TCP {
        let mut reversed_slot = mem::MaybeUninit::<TuplesKey>::uninit();
        unsafe {
            crate::contrack::init_reversed_tuples(&pkt.tuples.five, reversed_slot.as_mut_ptr())
        };
        let reversed_key = unsafe { reversed_slot.assume_init() };
        let tcp_publisher = crate::contrack::tcp::TcpPublisher::new(&reversed_key);
        let seen = crate::contrack::tcp::mark_tcp_seen(
            &reversed_key,
            &pkt.tcph,
            None,
            None,
            None,
            None,
            0,
            None,
            0,
            0,
            &tcp_publisher,
        );
        if seen.is_none() && crate::contrack::tuple_unavailable(&reversed_key) {
            return Err(TC_ACT_SHOT);
        }
    } else if pkt.l4proto == IPPROTO_UDP {
        let src_port = u16::from_be_bytes(pkt.udph.src);
        let dst_port = u16::from_be_bytes(pkt.udph.dst);
        if src_port == 53 || dst_port == 53 {
            return Err(TC_ACT_UNSPEC);
        }

        // Do not reverse-learn honk's own outbound UDP sockets into
        // CONN_STATE_MAP on wan_ingress: they bypass wan_egress, so recording
        // them pollutes CONN_STATE_MAP and triggers TC_ACT_SHOT after 120s.
        if wan_ingress_udp_is_honk_socket(ctx, pkt) {
            return Err(TC_ACT_UNSPEC);
        }

        let mut reversed_slot = mem::MaybeUninit::<TuplesKey>::uninit();
        unsafe {
            crate::contrack::init_reversed_tuples(&pkt.tuples.five, reversed_slot.as_mut_ptr())
        };
        let reversed_key = unsafe { reversed_slot.assume_init() };
        if !crate::contrack::udp::reverse_udp_available(&reversed_key, true) {
            return Err(TC_ACT_SHOT);
        }
    }

    Ok(TC_ACT_UNSPEC)
}

/// Probe whether a WAN-ingress UDP packet belongs to one of honk's own
/// outbound sockets (carrying `dae_socket_mark` or `CLASSIFIED_MARK`).
/// Kept out-of-line so the 40-byte `bpf_sock_tuple` does not inflate
/// `do_tproxy_wan_ingress`'s stack frame.
#[inline(never)]
fn wan_ingress_udp_is_honk_socket(ctx: &TcContext, pkt: &crate::transport::ParsedPacket) -> bool {
    use aya_ebpf_bindings::bindings::{
        bpf_sock_tuple, bpf_sock_tuple__bindgen_ty_1__bindgen_ty_1,
        bpf_sock_tuple__bindgen_ty_1__bindgen_ty_2,
    };
    let mut tuple_buf = core::mem::MaybeUninit::<bpf_sock_tuple>::uninit();
    let tuple = tuple_buf.as_mut_ptr();
    unsafe { honk_ebpf_common::conn::zero_in_place_volatile(tuple) };
    let tuple_size = if ctx.skb.protocol() as u16 == ETH_P_IP.to_be() {
        unsafe {
            (*tuple).__bindgen_anon_1.ipv4.daddr = pkt.tuples.five.dst_ip.u6_addr32[3];
            (*tuple).__bindgen_anon_1.ipv4.saddr = pkt.tuples.five.src_ip.u6_addr32[3];
            (*tuple).__bindgen_anon_1.ipv4.dport = pkt.tuples.five.dst_port.to_be();
            (*tuple).__bindgen_anon_1.ipv4.sport = pkt.tuples.five.src_port.to_be();
        }
        mem::size_of::<bpf_sock_tuple__bindgen_ty_1__bindgen_ty_1>() as u32
    } else if crate::sk::IPV6_SOCKETS_AVAILABLE.load() != 0 {
        unsafe {
            core::ptr::copy_nonoverlapping(
                pkt.tuples.five.dst_ip.u6_addr32.as_ptr(),
                (*tuple).__bindgen_anon_1.ipv6.daddr.as_mut_ptr(),
                4,
            );
            core::ptr::copy_nonoverlapping(
                pkt.tuples.five.src_ip.u6_addr32.as_ptr(),
                (*tuple).__bindgen_anon_1.ipv6.saddr.as_mut_ptr(),
                4,
            );
            (*tuple).__bindgen_anon_1.ipv6.dport = pkt.tuples.five.dst_port.to_be();
            (*tuple).__bindgen_anon_1.ipv6.sport = pkt.tuples.five.src_port.to_be();
        }
        mem::size_of::<bpf_sock_tuple__bindgen_ty_1__bindgen_ty_2>() as u32
    } else {
        return false;
    };
    let sk = unsafe {
        aya_ebpf_bindings::helpers::bpf_sk_lookup_udp(
            raw_skb(ctx) as *mut _,
            tuple,
            tuple_size,
            u64::MAX, // BPF_F_CURRENT_NETNS
            0,
        )
    };
    if sk.is_null() {
        return false;
    }
    let is_honk = crate::routing::bpf_sock_is_honk_bypass(sk as *const _);
    unsafe { aya_ebpf_bindings::helpers::bpf_sk_release(sk as *mut core::ffi::c_void) };
    is_honk
}

// TC entry points use raw __sk_buff pointer to avoid verifier
// "Arg#0 type STRUCT not supported" error on kernel >= 7.0.

#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
pub fn lan_ingress_l2(ctx: *mut __sk_buff) -> i32 {
    crate::fragment::record(lan_ingress_dispatch(ctx, 1))
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
pub fn lan_ingress_l3(ctx: *mut __sk_buff) -> i32 {
    let tc_ctx = tc_context(ctx);
    let is_l2 = (crate::transport::l3_link_h_len(&tc_ctx) == ETH_HLEN) as u32;
    crate::fragment::record(lan_ingress_dispatch(ctx, is_l2))
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
pub fn wan_ingress_l2(ctx: *mut __sk_buff) -> i32 {
    flatten(do_tproxy_wan_ingress(&tc_context(ctx), 14))
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
pub fn wan_ingress_l3(ctx: *mut __sk_buff) -> i32 {
    let ctx = tc_context(ctx);
    flatten(do_tproxy_wan_ingress(
        &ctx,
        crate::transport::l3_link_h_len(&ctx),
    ))
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
pub fn dae0peer_ingress(ctx: *mut __sk_buff) -> i32 {
    flatten(dae0::do_tproxy_dae0peer_ingress(&tc_context(ctx)))
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier")]
pub fn dae0_ingress(ctx: *mut __sk_buff) -> i32 {
    flatten(dae0::do_tproxy_dae0_ingress(&tc_context(ctx)))
}
