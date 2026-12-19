//! LAN TCP ingress subprograms (cached lookup and fresh route evaluation).

use aya_ebpf::programs::TcContext;
use aya_ebpf_bindings::bindings::__sk_buff;
use honk_ebpf_common::CLASSIFIED_MARK;

use super::{
    LAN_CONTINUE_REDIRECT, honk_lan_eval_route, pass_through_classified,
    redirect::{finish_lan_redirect, stage_lan_redirect},
};
use crate::{
    action::{TC_ACT_OK, TC_ACT_SHOT, Verdict, flatten},
    auxiliary::AuxPrep,
    ctx::{raw_skb, tc_context},
    egress::wan_outbound_is_alive,
    log_shim::*,
    maps::{PARAM, PKT_SCRATCH_KEY, ROUTING_HANDOFF_MAP},
    route::{OUTBOUND_BLOCK, OUTBOUND_DIRECT},
    transport::ETH_HLEN,
};

/// # Safety
/// `ctx` must be the TC `__sk_buff` context supplied by the kernel.
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn honk_lan_ingress_tcp(ctx: *mut __sk_buff, is_l2: u32) -> i32 {
    let tc_ctx = tc_context(ctx);
    let Some(pkt_ptr) = PKT_SCRATCH_KEY.get_ptr_mut(0) else {
        return TC_ACT_SHOT as i32;
    };
    let pkt = unsafe { &mut *pkt_ptr };

    let mut tcp_publisher = crate::contrack::tcp::TcpPublisher::new(&pkt.tuples.five);
    if crate::contrack::is_new_tcp_connection(&pkt.tcph) {
        // Before any conn/aux element exists, so a rejected flood leaves no state behind.
        if crate::new_flow_limit::exceeded(&pkt.tuples.five.src_ip) {
            return TC_ACT_SHOT as i32;
        }
        if !tcp_publisher.acquire(&tc_ctx, &pkt.tcph) {
            return TC_ACT_SHOT as i32;
        }
        pkt.incarnation = tcp_publisher.incarnation;
    }

    let verdict = if tcp_publisher.is_fresh() {
        unsafe { honk_lan_ingress_tcp_fresh(ctx, is_l2, tcp_publisher.expected_incarnation) }
    } else {
        unsafe {
            honk_lan_ingress_tcp_cached(ctx, tcp_publisher.incarnation, tcp_publisher.syn as u32)
        }
    };
    if verdict == LAN_CONTINUE_REDIRECT {
        finish_lan_redirect(ctx)
    } else {
        verdict
    }
}

/// # Safety
/// `ctx` must be the TC `__sk_buff` context supplied by the kernel.
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn honk_lan_ingress_tcp_cached(
    ctx: *mut __sk_buff,
    incarnation: u64,
    syn_raw: u32,
) -> i32 {
    let ctx = tc_context(ctx);
    flatten(do_tproxy_lan_ingress_tcp_cached(&ctx, incarnation, syn_raw))
}

#[inline(always)]
fn do_tproxy_lan_ingress_tcp_cached(ctx: &TcContext, incarnation: u64, syn_raw: u32) -> Verdict {
    let Some(pkt) = PKT_SCRATCH_KEY.get_ptr_mut(0) else {
        return Err(TC_ACT_SHOT);
    };
    let pkt = unsafe { &mut *pkt };
    let Some(syn) = crate::contrack::tcp::TcpSyn::from_u32(syn_raw) else {
        return Err(TC_ACT_SHOT);
    };
    let tcp_state =
        crate::contrack::tcp::mark_cached_tcp_seen(&pkt.tuples.five, &pkt.tcph, syn, incarnation);
    let tcp_state = match tcp_state {
        Some(state) => state,
        None => {
            if crate::contrack::is_new_tcp_connection(&pkt.tcph)
                || crate::contrack::tuple_unavailable(&pkt.tuples.five)
            {
                return Err(TC_ACT_SHOT);
            }
            return pass_through_classified(ctx);
        }
    };
    if (unsafe { tcp_state.meta.raw } >> 56) & 1 == 0 {
        return pass_through_classified(ctx);
    }

    let outbound = unsafe { tcp_state.meta.data.outbound };
    let mark = unsafe { tcp_state.meta.data.mark };
    let must = unsafe { tcp_state.meta.data.must };
    if pkt.tuples.five.dst_port == 53 && outbound == OUTBOUND_BLOCK {
        return Err(TC_ACT_SHOT);
    }
    let offload = unsafe { tcp_state.meta.raw } & honk_ebpf_common::ROUTING_META_FLAG_OFFLOAD != 0;

    // DNS never carries the mode-offload bit; only a terminal must-direct
    // result can pass natively on this path.
    if outbound == OUTBOUND_DIRECT && (must != 0 || offload) {
        crate::stats::count_tx(ctx, outbound);
        ctx.skb.set_mark(mark | CLASSIFIED_MARK);
        return Err(TC_ACT_OK);
    }
    let tcp_meta_raw = unsafe { tcp_state.meta.raw };
    let tcp_trace_id = tcp_state.trace_id;
    let tcp_incarnation = tcp_state.incarnation;
    pkt.trace_id = tcp_trace_id;
    pkt.incarnation = tcp_incarnation;
    stage_lan_redirect(pkt, tcp_meta_raw, 0, 0, AuxPrep::from_syn(syn))
}

/// # Safety
/// `ctx` must be the TC `__sk_buff` context supplied by the kernel.
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn honk_lan_ingress_tcp_fresh(
    ctx: *mut __sk_buff,
    is_l2: u32,
    expected_incarnation: u64,
) -> i32 {
    let ctx = tc_context(ctx);
    let link_h_len = if is_l2 != 0 { ETH_HLEN } else { 0 };
    flatten(do_tproxy_lan_ingress_tcp_fresh(
        &ctx,
        link_h_len,
        expected_incarnation,
    ))
}

#[inline(always)]
fn do_tproxy_lan_ingress_tcp_fresh(
    ctx: &TcContext,
    link_h_len: u32,
    expected_incarnation: u64,
) -> Verdict {
    let pkt = match PKT_SCRATCH_KEY.get_ptr_mut(0) {
        Some(ptr) => unsafe { &mut *ptr },
        None => return Err(TC_ACT_SHOT),
    };

    // Per-flow log, gated by PARAM.padding2 bit 0 (userspace writes 0 → off).
    if PARAM.load().padding2 & 1 != 0 {
        info!(ctx, target: "honk", "lan new flow: l4proto={} sport={} dport={}", pkt.l4proto, pkt.tuples.five.src_port, pkt.tuples.five.dst_port);
    }

    let mut tcp_state = crate::contrack::tcp::mark_fresh_tcp_seen(
        &pkt.tuples.five,
        &pkt.tcph,
        None,
        None,
        None,
        None,
        pkt.tuples.dscp,
        None,
        0,
        0,
        pkt.incarnation,
        expected_incarnation,
    );
    if tcp_state.is_none() && crate::maps::tuple_retiring(&pkt.tuples.five) {
        return Err(TC_ACT_SHOT);
    }

    let flags_packed = 1u64 | (u64::from(link_h_len == ETH_HLEN) << 1);
    if unsafe { honk_lan_eval_route(raw_skb(ctx), flags_packed) } != 0 {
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
    if !offload_direct && !(outbound == OUTBOUND_DIRECT && must != 0) {
        let ambiguous = pkt.route_witness.output.flags & honk_ebpf_common::ROUTE_TRACE_ENABLED != 0
            && (tcp_state
                .as_ref()
                .is_some_and(|state| state.trace_id == honk_ebpf_common::ROUTE_TRACE_LOST)
                || ROUTING_HANDOFF_MAP.get_ptr(&pkt.tuples.five).is_some());
        pkt.trace_id =
            crate::route::capture(&mut pkt.route_witness, &pkt.tuples.five, 0, ambiguous);
    }

    if let Some(state) = &mut tcp_state {
        state.mac.copy_from_slice(&pkt.ethh.src_addr);
        state.trace_id = pkt.trace_id;
        let meta = crate::contrack::build_routing_meta_with_offload(
            meta_outbound,
            mark,
            must,
            pkt.tuples.dscp,
            offload_direct,
        );
        state.meta = meta;
        if !crate::contrack::tcp::publish_tcp_routing(&pkt.tuples.five, state) {
            return Err(TC_ACT_SHOT);
        }
    } else {
        // Fail-closed for TCP when the conn state map is full.
        if (outbound == OUTBOUND_DIRECT && must != 0 || offload_direct) && mark == 0 {
            ctx.skb.set_mark(mark | CLASSIFIED_MARK);
            return Err(TC_ACT_OK);
        }
        return Err(TC_ACT_SHOT);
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
    let redirect_meta_raw = unsafe {
        crate::contrack::build_routing_meta(meta_outbound, mark, redirect_must, pkt.tuples.dscp).raw
    };
    stage_lan_redirect(
        pkt,
        redirect_meta_raw,
        routing_generation,
        0,
        AuxPrep::Publish,
    )
}
