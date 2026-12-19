//! LAN UDP ingress subprograms (cached lookup, local socket probe, routing, staging).

use core::{
    ffi::{c_long, c_void},
    mem,
};

use aya_ebpf::programs::TcContext;
use aya_ebpf_bindings::{
    bindings::{
        __sk_buff, BPF_FIB_LKUP_RET_NOT_FWDED, bpf_fib_lookup as BpfFibLookup, bpf_sock_tuple,
        bpf_sock_tuple__bindgen_ty_1__bindgen_ty_1, bpf_sock_tuple__bindgen_ty_1__bindgen_ty_2,
    },
    helpers::{bpf_fib_lookup, bpf_ktime_get_ns},
};
use honk_ebpf_common::{
    CLASSIFIED_MARK, DATAPATH_FLAG_NFQ_ENABLED, DATAPATH_FLAG_NFQ_READY, NFQUEUE_SIGNATURE_MARK,
    RedirectTuple, RoutingMeta,
    conn::{ConnState, UdpDecisionState},
    pack_nfqueue_mark,
};

use super::{
    LAN_CONTINUE_UDP_ROUTE, LAN_CONTINUE_UDP_STAGE, honk_lan_eval_route, pass_through_classified,
    redirect::stage_lan_redirect,
};
use crate::{
    action::{TC_ACT_OK, TC_ACT_SHOT, Verdict, flatten},
    auxiliary::AuxPrep,
    ctx::{raw_skb, tc_context},
    egress::wan_outbound_is_alive,
    log_shim::*,
    maps::{PARAM, PKT_SCRATCH_KEY, UDP_DECISION_SCRATCH_MAP},
    route::{OUTBOUND_BLOCK, OUTBOUND_CONTROL_PLANE_ROUTING, OUTBOUND_DIRECT},
    sk,
    transport::{ETH_HLEN, ETH_P_IP, ParsedPacket},
};

const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;

/// Publish all token-bound auxiliary state before exposing Pending to followers.
///
/// # Safety
/// `ctx` must be the TC `__sk_buff` context supplied by the kernel.
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn honk_lan_ingress_udp_stage(ctx: *mut __sk_buff) -> i32 {
    let ctx = tc_context(ctx);
    let Some(pkt_ptr) = PKT_SCRATCH_KEY.get_ptr_mut(0) else {
        return TC_ACT_SHOT as i32;
    };
    let pkt = unsafe { &mut *pkt_ptr };
    flatten(stage_udp_decision(
        &ctx,
        pkt,
        pkt.wan_routing_meta,
        pkt.wan_routing_generation,
    ))
}

#[inline(always)]
fn stage_udp_decision(
    ctx: &TcContext,
    pkt: &mut ParsedPacket,
    routing_meta_raw: u64,
    routing_generation: u64,
) -> Verdict {
    let routing_meta = RoutingMeta {
        raw: routing_meta_raw,
    };
    let outbound = unsafe { routing_meta.data.outbound };
    let mark = unsafe { routing_meta.data.mark };
    let must = unsafe { routing_meta.data.must };
    let Some(scratch_ptr) = UDP_DECISION_SCRATCH_MAP.get_ptr_mut(0) else {
        crate::contrack::udp::abort_udp_preparing(&pkt.tuples.five, pkt.incarnation, 0);
        return Err(TC_ACT_SHOT);
    };
    unsafe { crate::maps::zero_udp_decision_scratch(scratch_ptr) };
    let scratch = unsafe { &mut *scratch_ptr };
    let Some(decision_token) = crate::contrack::udp::allocate_udp_decision_token(&pkt.tuples.five)
    else {
        crate::contrack::udp::abort_udp_preparing(&pkt.tuples.five, pkt.incarnation, 0);
        return Err(TC_ACT_SHOT);
    };
    pkt.trace_id = crate::route::capture(
        &mut pkt.route_witness,
        &pkt.tuples.five,
        decision_token,
        false,
    );
    let now = unsafe { bpf_ktime_get_ns() };
    scratch.redirect_key = RedirectTuple::from_tuples(&pkt.tuples.five);

    scratch.redirect.ifindex = unsafe { (*raw_skb(ctx)).ifindex };
    scratch.redirect.smac.copy_from_slice(&pkt.ethh.src_addr);
    scratch.redirect.dmac.copy_from_slice(&pkt.ethh.dst_addr);
    scratch.redirect.last_seen_ns = now;
    scratch.redirect.outbound = OUTBOUND_CONTROL_PLANE_ROUTING;
    scratch.redirect.decision_token = decision_token;
    scratch.redirect.incarnation = pkt.incarnation;
    if crate::auxiliary::publish_redirect(&pkt.tuples.five, scratch, false).is_err() {
        crate::contrack::udp::abort_udp_preparing(
            &pkt.tuples.five,
            pkt.incarnation,
            decision_token,
        );
        return Err(TC_ACT_SHOT);
    }

    scratch.handoff.last_seen_ns = now;
    scratch.handoff.routing_generation = routing_generation;
    scratch.handoff.trace_id = pkt.trace_id;
    scratch.handoff.incarnation = pkt.incarnation;
    scratch.handoff.result.mark = mark;
    scratch.handoff.result.must = must;
    scratch.handoff.result.outbound = outbound;
    scratch.handoff.result.dscp = pkt.tuples.dscp;
    scratch.handoff.result.decision_token = decision_token;
    scratch
        .handoff
        .result
        .mac
        .copy_from_slice(&pkt.ethh.src_addr);
    if crate::auxiliary::publish_handoff(&pkt.tuples.five, scratch, false).is_err() {
        crate::contrack::udp::abort_udp_preparing(
            &pkt.tuples.five,
            pkt.incarnation,
            decision_token,
        );
        return Err(TC_ACT_SHOT);
    }

    crate::contrack::udp::populate_udp_conn_state(
        &mut scratch.state,
        routing_meta,
        &pkt.ethh.src_addr,
        UdpDecisionState::Pending,
        decision_token,
        pkt.incarnation,
    );
    scratch.state.trace_id = pkt.trace_id;
    if !crate::contrack::udp::publish_claimed_udp_state(&pkt.tuples.five, &scratch.state) {
        crate::contrack::udp::abort_udp_preparing(
            &pkt.tuples.five,
            pkt.incarnation,
            decision_token,
        );
        return Err(TC_ACT_SHOT);
    }

    ctx.skb.set_mark(NFQUEUE_SIGNATURE_MARK | decision_token);
    Err(TC_ACT_OK)
}

#[inline(always)]
fn cached_udp_decision(ctx: &TcContext, pkt: &mut ParsedPacket, state: &ConnState) -> Verdict {
    if state.is_wan_ingress_direction != 0 {
        return pass_through_classified(ctx);
    }

    if state.state == UdpDecisionState::Preparing as u8
        || state.state == UdpDecisionState::Aborted as u8
    {
        return Err(TC_ACT_SHOT);
    }
    if state.state == UdpDecisionState::Pending as u8
        || state.state == UdpDecisionState::DirectArmed as u8
    {
        let flags = crate::maps::datapath_flags();
        if flags & DATAPATH_FLAG_NFQ_ENABLED != 0
            && flags & DATAPATH_FLAG_NFQ_READY != 0
            && let Some(mark) = pack_nfqueue_mark(state.decision_token)
        {
            ctx.skb.set_mark(mark);
            return Err(TC_ACT_OK);
        }
        return Err(TC_ACT_SHOT);
    }
    if state.state == UdpDecisionState::Block as u8 {
        return Err(TC_ACT_SHOT);
    }
    if state.state != UdpDecisionState::None as u8 && state.state != UdpDecisionState::Proxy as u8 {
        return Err(TC_ACT_SHOT);
    }

    let meta_raw = unsafe { state.meta.raw };
    if (meta_raw >> 56) & 1 == 0 {
        return pass_through_classified(ctx);
    }
    let outbound = unsafe { state.meta.data.outbound };
    let mark = unsafe { state.meta.data.mark };
    let must = unsafe { state.meta.data.must };
    let offload = meta_raw & honk_ebpf_common::ROUTING_META_FLAG_OFFLOAD != 0;

    if state.state == UdpDecisionState::Proxy as u8 {
        if state.decision_token == 0 {
            return Err(TC_ACT_SHOT);
        }
        pkt.trace_id = state.trace_id;
        pkt.incarnation = state.incarnation;
        return stage_lan_redirect(
            pkt,
            meta_raw,
            0,
            state.decision_token,
            AuxPrep::RedirectOnly,
        );
    }
    if state.decision_token != 0 && (outbound != OUTBOUND_DIRECT || !offload || must != 0) {
        return Err(TC_ACT_SHOT);
    }
    if outbound == OUTBOUND_DIRECT && (must != 0 || offload) {
        crate::stats::count_tx(ctx, outbound);
        ctx.skb.set_mark(mark | CLASSIFIED_MARK);
        return Err(TC_ACT_OK);
    }

    // Direct/block cached UDP flows still require the outbound health gate;
    // unlike cached TCP, neither has a control-plane exemption here.
    if !wan_outbound_is_alive(ctx, outbound, pkt.l4proto, pkt.tuples.five.dst_port) {
        return Err(TC_ACT_SHOT);
    }
    pkt.trace_id = state.trace_id;
    pkt.incarnation = state.incarnation;
    stage_lan_redirect(pkt, meta_raw, 0, state.decision_token, AuxPrep::Refresh)
}

/// Confirm that a wildcard socket match names a host-local route. Socket
/// lookup also matches forwarded destinations; only `NOT_FWDED` is eligible
/// after the earlier broadcast/multicast rejection. Every forwarded or
/// ambiguous FIB result stays on the transparent routing path.
#[inline(always)]
fn wildcard_socket_destination_is_local(ctx: &TcContext, pkt: &ParsedPacket) -> bool {
    let mut fib_slot = mem::MaybeUninit::<BpfFibLookup>::uninit();
    unsafe { honk_ebpf_common::conn::zero_in_place_volatile(fib_slot.as_mut_ptr()) };
    let fib = unsafe { &mut *fib_slot.as_mut_ptr() };
    fib.family = if pkt.ethh.ether_type == ETH_P_IP.to_be() {
        AF_INET
    } else {
        AF_INET6
    };
    fib.l4_protocol = pkt.l4proto;
    fib.sport = pkt.tuples.five.src_port.to_be();
    fib.dport = pkt.tuples.five.dst_port.to_be();
    fib.ifindex = unsafe { (*raw_skb(ctx)).ifindex };
    unsafe {
        fib.__bindgen_anon_1.tot_len = (*raw_skb(ctx)).len as u16;
        if fib.family == AF_INET {
            fib.__bindgen_anon_2.tos = pkt.tuples.dscp << 2;
        }
        if fib.family == AF_INET {
            fib.__bindgen_anon_3.ipv4_src = pkt.tuples.five.src_ip.u6_addr32[3];
            fib.__bindgen_anon_4.ipv4_dst = pkt.tuples.five.dst_ip.u6_addr32[3];
        } else {
            fib.__bindgen_anon_3.ipv6_src = pkt.tuples.five.src_ip.u6_addr32;
            fib.__bindgen_anon_4.ipv6_dst = pkt.tuples.five.dst_ip.u6_addr32;
        }
    }
    let result = unsafe {
        bpf_fib_lookup(
            raw_skb(ctx) as *mut c_void,
            fib,
            mem::size_of::<BpfFibLookup>() as i32,
            0,
        )
    };
    result == BPF_FIB_LKUP_RET_NOT_FWDED as c_long
}

/// Flat sibling for LAN UDP cached lookup and local non-dae socket probing.
/// Runs as a peer of `honk_lan_ingress_udp_route` under
/// `lan_ingress_dispatch` so `bpf_sock_tuple` + `BpfFibLookup` +
/// `observe_local_udp_reply` never stack on top of the UDP routing /
/// `stage_udp_decision` call chain.
///
/// # Safety
/// `ctx` must be the TC `__sk_buff` context supplied by the kernel.
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn honk_lan_ingress_udp_pre(ctx: *mut __sk_buff) -> i32 {
    let ctx = tc_context(ctx);
    match lan_ingress_udp_pre(&ctx) {
        Ok(a) | Err(a) => a as i32,
    }
}

#[inline(always)]
fn lan_ingress_udp_pre(ctx: &TcContext) -> Verdict {
    let pkt = match PKT_SCRATCH_KEY.get_ptr_mut(0) {
        Some(ptr) => unsafe { &mut *ptr },
        None => return Err(TC_ACT_SHOT),
    };

    // Per-flow log, gated by PARAM.padding2 bit 0 (userspace writes 0 → off).
    if PARAM.load().padding2 & 1 != 0 {
        info!(ctx, target: "honk", "lan new flow: l4proto={} sport={} dport={}", pkt.l4proto, pkt.tuples.five.src_port, pkt.tuples.five.dst_port);
    }

    let short_lived_udp = crate::contrack::is_short_lived_udp_traffic(&pkt.tuples.five);
    if !short_lived_udp {
        // Refusal is not a miss: expired/Preparing tuples never reach probing
        // or new-flow publication.
        match crate::contrack::udp::lookup_udp_available(&pkt.tuples.five) {
            Ok(Some(state)) => return cached_udp_decision(ctx, pkt, state),
            Ok(None) => {}
            Err(()) if crate::contrack::udp::is_expired_native_direct_udp(&pkt.tuples.five) => {
                return Ok(LAN_CONTINUE_UDP_ROUTE as c_long);
            }
            Err(()) => return Err(TC_ACT_SHOT),
        }
    }

    // A local DNS listener must not short-circuit the configured traffic policy.
    if pkt.tuples.five.dst_port != 53 {
        if crate::contrack::udp::local_udp_reply_seen(&pkt.tuples.five) {
            return pass_through_classified(ctx);
        }
        let mut tuple_slot = mem::MaybeUninit::<bpf_sock_tuple>::uninit();
        unsafe { honk_ebpf_common::conn::zero_in_place_volatile(tuple_slot.as_mut_ptr()) };
        let tuple = unsafe { &mut *tuple_slot.as_mut_ptr() };
        let tuple_size = if pkt.ethh.ether_type == ETH_P_IP.to_be() {
            unsafe {
                tuple.__bindgen_anon_1.ipv4.daddr = pkt.tuples.five.dst_ip.u6_addr32[3];
                tuple.__bindgen_anon_1.ipv4.saddr = pkt.tuples.five.src_ip.u6_addr32[3];
                tuple.__bindgen_anon_1.ipv4.dport = pkt.tuples.five.dst_port.to_be();
                tuple.__bindgen_anon_1.ipv4.sport = pkt.tuples.five.src_port.to_be();
            }
            mem::size_of::<bpf_sock_tuple__bindgen_ty_1__bindgen_ty_1>() as u32
        } else {
            unsafe {
                core::ptr::copy_nonoverlapping(
                    pkt.tuples.five.dst_ip.u6_addr32.as_ptr(),
                    tuple.__bindgen_anon_1.ipv6.daddr.as_mut_ptr(),
                    4,
                );
                core::ptr::copy_nonoverlapping(
                    pkt.tuples.five.src_ip.u6_addr32.as_ptr(),
                    tuple.__bindgen_anon_1.ipv6.saddr.as_mut_ptr(),
                    4,
                );
                tuple.__bindgen_anon_1.ipv6.dport = pkt.tuples.five.dst_port.to_be();
                tuple.__bindgen_anon_1.ipv6.sport = pkt.tuples.five.src_port.to_be();
            }
            mem::size_of::<bpf_sock_tuple__bindgen_ty_1__bindgen_ty_2>() as u32
        };

        let param = PARAM.load();
        if let Some(probe) = sk::probe_udp_socket(ctx, tuple, tuple_size, param.dae_netns_id as u64)
            && !probe.is_dae_socket
            && (!probe.is_wildcard || wildcard_socket_destination_is_local(ctx, pkt))
        {
            // No routing witness is consumed after this local-service exit.
            // Its tuple keeps nested expiry hints off the bounded TC stack.
            crate::contrack::udp::observe_local_udp_reply(
                &pkt.tuples.five,
                &mut pkt.route_witness.tuple,
            );
            return pass_through_classified(ctx);
        }
    }

    Ok(LAN_CONTINUE_UDP_ROUTE as c_long)
}

/// # Safety
/// `ctx` must be the TC `__sk_buff` context supplied by the kernel.
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn honk_lan_ingress_udp_route(ctx: *mut __sk_buff, is_l2: u32) -> i32 {
    let ctx = tc_context(ctx);
    let link_h_len = if is_l2 != 0 { ETH_HLEN } else { 0 };
    match do_tproxy_lan_ingress_udp_route(&ctx, link_h_len) {
        Ok(a) | Err(a) => a as i32,
    }
}

#[inline(always)]
fn do_tproxy_lan_ingress_udp_route(ctx: &TcContext, link_h_len: u32) -> Verdict {
    let pkt = match PKT_SCRATCH_KEY.get_ptr_mut(0) {
        Some(ptr) => unsafe { &mut *ptr },
        None => return Err(TC_ACT_SHOT),
    };

    let flags = crate::maps::datapath_flags();
    let short_lived_udp = crate::contrack::is_short_lived_udp_traffic(&pkt.tuples.five);
    // Repeated stateless UDP/53 queries on a cached tuple refresh REDIRECT_TRACK
    // in place without allocating map entries (raw must DNS skips ROUTING_HANDOFF_MAP).
    let cached_stateless_dns = short_lived_udp
        && crate::flow::redirect_identity(&RedirectTuple::from_tuples(&pkt.tuples.five))
            .is_some_and(|id| id.incarnation == 0 && id.decision_token == 0);
    if !cached_stateless_dns && crate::new_flow_limit::exceeded(&pkt.tuples.five.src_ip) {
        return Err(TC_ACT_SHOT);
    }
    if !short_lived_udp {
        if let Some(incarnation) =
            crate::contrack::udp::claim_udp_preparing(&pkt.tuples.five, &pkt.ethh.src_addr)
        {
            pkt.incarnation = incarnation;
        } else if let Some(state) = crate::contrack::udp::lookup_udp_seen(&pkt.tuples.five) {
            return cached_udp_decision(ctx, pkt, state);
        } else {
            return Err(TC_ACT_SHOT);
        }
    }

    let flags_packed = u64::from(link_h_len == ETH_HLEN) << 1;
    if unsafe { honk_lan_eval_route(raw_skb(ctx), flags_packed) } != 0 {
        if !short_lived_udp {
            crate::contrack::udp::abort_udp_preparing(&pkt.tuples.five, pkt.incarnation, 0);
        }
        return Err(TC_ACT_SHOT);
    }
    let meta_raw = pkt.wan_routing_meta;
    let routing_generation = pkt.wan_routing_generation;
    let token = pkt.wan_decision_token;
    let meta_outbound = (meta_raw & 0xFF) as u8;
    let mark = ((meta_raw >> 8) & 0xFFFF_FFFF) as u32;
    let outbound = (token & 0xFF) as u8;
    let must = ((token >> 8) & 0xFF) as u8;
    let offload_direct = ((token >> 16) & 1) != 0;
    let domain_final = ((token >> 17) & 1) != 0;

    if short_lived_udp {
        if !offload_direct && !(outbound == OUTBOUND_DIRECT && must != 0) {
            pkt.trace_id =
                crate::route::capture(&mut pkt.route_witness, &pkt.tuples.five, 0, false);
        }
    } else {
        let unresolved_direct = outbound == OUTBOUND_DIRECT && !offload_direct;
        let control_plane_routing = outbound == OUTBOUND_CONTROL_PLANE_ROUTING;
        let preliminary_proxy = outbound != OUTBOUND_DIRECT
            && outbound != OUTBOUND_BLOCK
            && outbound != OUTBOUND_CONTROL_PLANE_ROUTING;
        let domain_can_change = !domain_final;
        let stage_required = must == 0
            && !offload_direct
            && outbound != OUTBOUND_BLOCK
            && (unresolved_direct
                || control_plane_routing
                || (preliminary_proxy
                    && domain_can_change
                    && (unsafe {
                        crate::transport::honk_udp_has_quic_long_header(
                            raw_skb(ctx),
                            u32::from(link_h_len == ETH_HLEN),
                        )
                    } != 0)));

        if stage_required && flags & DATAPATH_FLAG_NFQ_ENABLED != 0 {
            let current_nfq_flags = crate::maps::datapath_flags();
            if flags & DATAPATH_FLAG_NFQ_READY == 0
                || current_nfq_flags & (DATAPATH_FLAG_NFQ_ENABLED | DATAPATH_FLAG_NFQ_READY)
                    != (DATAPATH_FLAG_NFQ_ENABLED | DATAPATH_FLAG_NFQ_READY)
            {
                crate::contrack::udp::abort_udp_preparing(&pkt.tuples.five, pkt.incarnation, 0);
                return Err(TC_ACT_SHOT);
            }
            let pending_meta =
                crate::contrack::build_routing_meta(meta_outbound, mark, must, pkt.tuples.dscp);
            pkt.wan_routing_meta = unsafe { pending_meta.raw };
            pkt.wan_routing_generation = routing_generation;
            return Ok(LAN_CONTINUE_UDP_STAGE as c_long);
        }

        if unsafe { honk_lan_ingress_udp_publish() } != 0 {
            return Err(TC_ACT_SHOT);
        }
    }

    if pkt.tuples.five.dst_port == 53 && outbound == OUTBOUND_BLOCK {
        return Err(TC_ACT_SHOT);
    }
    if (outbound == OUTBOUND_DIRECT && must != 0) || offload_direct {
        if PARAM.load().padding2 & 1 != 0 {
            info!(ctx, target: "honk", "direct offload path");
        }
        crate::stats::count_tx(ctx, meta_outbound);
        ctx.skb.set_mark(mark | CLASSIFIED_MARK);
        return Err(TC_ACT_OK);
    }
    if outbound == OUTBOUND_DIRECT && PARAM.load().padding2 & 1 != 0 {
        info!(ctx, target: "honk", "direct(no must, no offload) → control plane");
    }
    // Direct bypasses the health gate; block and proxy outbounds do not.
    if outbound != OUTBOUND_DIRECT
        && !wan_outbound_is_alive(ctx, outbound, pkt.l4proto, pkt.tuples.five.dst_port)
    {
        return Err(TC_ACT_SHOT);
    }
    let redirect_must = if outbound == OUTBOUND_BLOCK { 0 } else { must };
    if pkt.tuples.five.dst_port == 53 && pkt.is_fragmented != 0 {
        // Non-host Ethernet traffic may be bridged without inet prerouting, even before
        // an interface watcher has installed the destination port's egress fence.
        if link_h_len != 0 && unsafe { (*raw_skb(ctx)).pkt_type } != 0 {
            return Err(TC_ACT_SHOT);
        }
        // Re-read readiness before publication; the kernel grace barrier drains this invocation.
        let current_nfq_flags = crate::maps::datapath_flags();
        if current_nfq_flags & (DATAPATH_FLAG_NFQ_ENABLED | DATAPATH_FLAG_NFQ_READY)
            != (DATAPATH_FLAG_NFQ_ENABLED | DATAPATH_FLAG_NFQ_READY)
        {
            return Err(TC_ACT_SHOT);
        }
    }
    let redirect_meta_raw = unsafe {
        crate::contrack::build_routing_meta(meta_outbound, mark, redirect_must, pkt.tuples.dscp).raw
    };
    stage_lan_redirect(
        pkt,
        redirect_meta_raw,
        routing_generation,
        0,
        AuxPrep::Refresh,
    )
}

/// Publishes the routed, unstaged UDP decision for the claimed tuple. It reads
/// the decision back from packet scratch, so it is verified once instead of once
/// per stage-decision state of the caller. Returns -1 after aborting the claim.
///
/// # Safety
/// Only the LAN UDP route path calls this, after routing filled this CPU's packet scratch.
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn honk_lan_ingress_udp_publish() -> i32 {
    let Some(pkt_ptr) = PKT_SCRATCH_KEY.get_ptr_mut(0) else {
        return -1;
    };
    let pkt = unsafe { &mut *pkt_ptr };
    let meta_raw = pkt.wan_routing_meta;
    let token = pkt.wan_decision_token;
    let meta_outbound = (meta_raw & 0xFF) as u8;
    let mark = ((meta_raw >> 8) & 0xFFFF_FFFF) as u32;
    let outbound = (token & 0xFF) as u8;
    let must = ((token >> 8) & 0xFF) as u8;
    let offload_direct = ((token >> 16) & 1) != 0;
    if !offload_direct && !(outbound == OUTBOUND_DIRECT && must != 0) {
        pkt.trace_id = crate::route::capture(&mut pkt.route_witness, &pkt.tuples.five, 0, false);
    }
    let meta = crate::contrack::build_routing_meta_with_offload(
        meta_outbound,
        mark,
        must,
        pkt.tuples.dscp,
        offload_direct,
    );
    let Some(scratch_ptr) = UDP_DECISION_SCRATCH_MAP.get_ptr_mut(0) else {
        crate::contrack::udp::abort_udp_preparing(&pkt.tuples.five, pkt.incarnation, 0);
        return -1;
    };
    let state = unsafe { &mut (*scratch_ptr).state };
    crate::contrack::udp::populate_udp_conn_state(
        state,
        meta,
        &pkt.ethh.src_addr,
        UdpDecisionState::None,
        0,
        pkt.incarnation,
    );
    state.trace_id = pkt.trace_id;
    if !crate::contrack::udp::publish_claimed_udp_state(&pkt.tuples.five, state) {
        crate::contrack::udp::abort_udp_preparing(&pkt.tuples.five, pkt.incarnation, 0);
        return -1;
    }
    0
}
