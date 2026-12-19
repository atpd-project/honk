//! LAN redirect staging, auxiliary track/handoff publication, and TC commit.

use core::ffi::c_long;

use aya_ebpf::programs::TcContext;
use aya_ebpf_bindings::{
    bindings::__sk_buff,
    helpers::{bpf_ktime_get_ns, bpf_redirect, bpf_redirect_peer},
};
use honk_ebpf_common::{
    NFQUEUE_SIGNATURE_MARK, RedirectTuple, RoutingMeta, TPROXY_MARK, UdpDnsRoute, conn::BpfStatsKey,
};

use super::LAN_CONTINUE_REDIRECT;
use crate::{
    action::{TC_ACT_OK, TC_ACT_SHOT, Verdict, flatten},
    auxiliary::{AuxPrep, redirect_needs_publish},
    ctx::{raw_skb, tc_context},
    maps::{PARAM, PKT_SCRATCH_KEY, UDP_DECISION_SCRATCH_MAP, increment_bpf_stat},
    sk_lookup::udp_listener_marker,
    transport::{IPPROTO_TCP, IPPROTO_UDP, ParsedPacket},
};

#[inline(always)]
pub(super) fn stage_lan_redirect(
    pkt: &mut ParsedPacket,
    routing_meta_raw: u64,
    routing_generation: u64,
    decision_token: u32,
    policy: AuxPrep,
) -> Verdict {
    pkt.wan_routing_meta = routing_meta_raw;
    pkt.wan_routing_generation = routing_generation;
    pkt.wan_decision_token = decision_token;
    pkt.handoff_pid = policy as u32;
    Ok(LAN_CONTINUE_REDIRECT as c_long)
}

#[inline(always)]
pub(super) fn finish_lan_redirect(ctx: *mut __sk_buff) -> i32 {
    let Some(pkt) = PKT_SCRATCH_KEY.get_ptr(0) else {
        return TC_ACT_SHOT as i32;
    };
    let pkt = unsafe { &*pkt };
    let prep = unsafe {
        honk_lan_redirect(
            ctx,
            pkt.wan_routing_meta,
            pkt.wan_routing_generation,
            pkt.wan_decision_token,
            pkt.handoff_pid,
        )
    };
    if prep != LAN_CONTINUE_REDIRECT {
        return prep;
    }
    let track = unsafe { honk_lan_publish_redirect(ctx) };
    if track != 0 {
        return track;
    }
    unsafe { honk_lan_commit_redirect(ctx) }
}

/// Complete `commit_tcp_intercept` and the final TC redirect/mark exit in a
/// shallow sibling frame after both auxiliary publications have popped.
///
/// # Safety
/// `ctx` must be the TC `__sk_buff` context supplied by the kernel.
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn honk_lan_commit_redirect(ctx: *mut __sk_buff) -> i32 {
    let ctx = tc_context(ctx);
    let Some(pkt) = PKT_SCRATCH_KEY.get_ptr(0) else {
        return TC_ACT_SHOT as i32;
    };
    let pkt = unsafe { &*pkt };
    if pkt.handoff_pid == AuxPrep::Publish as u32
        && !crate::contrack::tcp::commit_tcp_intercept(
            &pkt.tuples.five,
            u32::from_be_bytes(pkt.tcph.seq),
            pkt.incarnation,
        )
    {
        return TC_ACT_SHOT as i32;
    }
    let dns_route_mark = pkt.direct_mark_index;
    if dns_route_mark & NFQUEUE_SIGNATURE_MARK != 0 {
        // Keep all pieces in the host for native reassembly. TC cb is not
        // netfilter metadata; the offset-zero skb mark carries DNS authority.
        ctx.skb.set_mark(dns_route_mark);
        unsafe { (*raw_skb(&ctx)).priority = pkt.trace_id };
        return TC_ACT_OK as i32;
    }

    // Redirect to host-side dae0. The netkit or veth peer delivers it inside
    // daens as dae0peer, where sk_lookup selects the local TPROXY listener.
    let param = PARAM.load();
    // bpf_redirect_peer() bypasses the CPU backlog for paired links.
    // Requires kernel >= 6.8 (CVE-2025-37959 fix). Userspace verifies the
    // kernel version before enabling this flag.
    if param.use_redirect_peer != 0 {
        unsafe { bpf_redirect_peer(param.dae0_ifindex, 0) as i32 }
    } else {
        unsafe { bpf_redirect(param.dae0_ifindex, 0) as i32 }
    }
}

/// Publish or refresh `REDIRECT_TRACK` / `CLIENT_REPLY_TRACK` in its own frame
/// so `honk_lan_redirect` stays well below Linux 6.1's spill-slot pressure.
///
/// # Safety
/// `ctx` must be the TC `__sk_buff` context supplied by the kernel.
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn honk_lan_publish_redirect(ctx: *mut __sk_buff) -> i32 {
    let ctx = tc_context(ctx);
    let Some(pkt) = PKT_SCRATCH_KEY.get_ptr(0) else {
        return TC_ACT_SHOT as i32;
    };
    let pkt = unsafe { &*pkt };
    let Some(policy) = AuxPrep::from_u32(pkt.handoff_pid) else {
        return TC_ACT_SHOT as i32;
    };
    let outbound = unsafe {
        RoutingMeta {
            raw: pkt.wan_routing_meta,
        }
        .data
        .outbound
    };
    let now = unsafe { bpf_ktime_get_ns() };
    let redirect_tuple = RedirectTuple::from_tuples(&pkt.tuples.five);
    let Ok(write_track) = redirect_needs_publish(
        &pkt.tuples.five,
        &redirect_tuple,
        policy,
        pkt.wan_decision_token,
        pkt.incarnation,
        now,
    ) else {
        return TC_ACT_SHOT as i32;
    };
    if write_track {
        // Built in per-CPU scratch, not on the stack: the LAN classifier is at
        // the verifier's combined stack limit.
        let Some(scratch) = UDP_DECISION_SCRATCH_MAP.get_ptr_mut(0) else {
            increment_bpf_stat(BpfStatsKey::RedirectTrackInsertFailure);
            return TC_ACT_SHOT as i32;
        };
        let scratch = unsafe { &mut *scratch };
        scratch.redirect_key = redirect_tuple;
        unsafe { honk_ebpf_common::conn::zero_in_place_volatile(&raw mut scratch.redirect) };
        scratch.redirect.ifindex = unsafe { (*raw_skb(&ctx)).ifindex };
        scratch.redirect.smac.copy_from_slice(&pkt.ethh.src_addr);
        scratch.redirect.dmac.copy_from_slice(&pkt.ethh.dst_addr);
        scratch.redirect.last_seen_ns = now;
        // Record the final outbound so dae0_ingress can attribute replies.
        scratch.redirect.outbound = outbound;
        scratch.redirect.decision_token = pkt.wan_decision_token;
        scratch.redirect.incarnation = pkt.incarnation;
        if crate::auxiliary::publish_redirect(&pkt.tuples.five, scratch, policy == AuxPrep::Publish)
            .is_err()
        {
            return TC_ACT_SHOT as i32;
        }
    }
    0
}

/// # Safety
/// `ctx` must be the TC `__sk_buff` context supplied by the kernel.
/// `pkt.trace_id` and `pkt.incarnation` must already hold the target flow values
/// in `PKT_SCRATCH_KEY` before calling this subprogram.
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn honk_lan_redirect(
    ctx: *mut __sk_buff,
    routing_meta_raw: u64,
    routing_generation: u64,
    decision_token: u32,
    policy_raw: u32,
) -> i32 {
    let ctx = tc_context(ctx);
    let Some(policy) = AuxPrep::from_u32(policy_raw) else {
        return TC_ACT_SHOT as i32;
    };
    let Some(pkt_ptr) = PKT_SCRATCH_KEY.get_ptr_mut(0) else {
        return TC_ACT_SHOT as i32;
    };
    let pkt = unsafe { &mut *pkt_ptr };
    flatten(redirect_lan_packet_to_control_plane(
        &ctx,
        pkt,
        routing_meta_raw,
        policy,
        decision_token,
        routing_generation,
        pkt.trace_id,
        pkt.incarnation,
    ))
}

#[inline(always)]
fn redirect_lan_packet_to_control_plane(
    ctx: &TcContext,
    pkt: &mut ParsedPacket,
    routing_meta_raw: u64,
    policy: AuxPrep,
    decision_token: u32,
    routing_generation: u64,
    trace_id: u32,
    incarnation: u64,
) -> Verdict {
    if pkt.l4proto == IPPROTO_TCP && PARAM.load().tcp_daens_netns_id < 0 {
        return Err(TC_ACT_SHOT);
    }
    let routing_meta = RoutingMeta {
        raw: routing_meta_raw,
    };
    let dns_route_mark = if pkt.l4proto == IPPROTO_UDP && pkt.tuples.five.dst_port == 53 {
        let Some(route) =
            UdpDnsRoute::new(unsafe { routing_meta.data.outbound }, routing_generation)
        else {
            return Err(TC_ACT_SHOT);
        };
        if pkt.is_fragmented != 0 {
            route.to_nfqueue_mark()
        } else {
            route.to_mark()
        }
    } else {
        0
    };
    pkt.direct_mark_index = dns_route_mark;
    let dns_fragment = dns_route_mark & NFQUEUE_SIGNATURE_MARK != 0;
    let now = unsafe { bpf_ktime_get_ns() };

    // Account this LAN → outbound packet against the final outbound
    // (redirect path; the direct+must pass-through exits count separately).
    crate::stats::count_tx(ctx, unsafe { routing_meta.data.outbound });

    if !dns_fragment {
        // The link crossing may scrub skb->mark; dae0peer restores routing
        // authority from cb[2] after validating the carrier.
        ctx.skb
            .set_mark(TPROXY_MARK | (pkt.listener_l4proto as u32));
        unsafe {
            (*raw_skb(ctx)).cb[0] = TPROXY_MARK;
            (*raw_skb(ctx)).cb[1] = pkt.listener_l4proto as u32;
            (*raw_skb(ctx)).cb[2] = dns_route_mark;
            let syn =
                pkt.l4proto == IPPROTO_TCP && crate::contrack::is_new_tcp_connection(&pkt.tcph);
            // Values first, then stores at fixed offsets: branch-local stores
            // get merged into one store through a modified ctx pointer.
            let (cb3, cb4) = if syn {
                (incarnation as u32, (incarnation >> 32) as u32)
            } else if pkt.l4proto == IPPROTO_UDP {
                (trace_id, udp_listener_marker(&pkt.tuples.five))
            } else {
                (0, 0)
            };
            (*raw_skb(ctx)).cb[3] = cb3;
            (*raw_skb(ctx)).cb[4] = cb4;
        }
    }

    // Raw must UDP53 is admitted from the per-packet carrier, so only flows
    // that userspace may look up publish a tuple handoff.
    let raw_must_dns = dns_route_mark != 0 && unsafe { routing_meta.data.must != 0 };
    let write_handoff = !raw_must_dns
        && policy
            .handoff_needs_publish(&pkt.tuples.five, decision_token, incarnation, now)
            .map_err(|_| TC_ACT_SHOT)?;
    if write_handoff {
        let scratch = UDP_DECISION_SCRATCH_MAP.get_ptr_mut(0).ok_or(TC_ACT_SHOT)?;
        let scratch = unsafe { &mut *scratch };
        let handoff = &mut scratch.handoff;
        unsafe { honk_ebpf_common::conn::zero_in_place_volatile(handoff) };
        handoff.last_seen_ns = now;
        handoff.routing_generation = if routing_generation != 0 {
            routing_generation
        } else {
            crate::route::captured_generation(trace_id)
        };
        handoff.trace_id = trace_id;
        handoff.incarnation = incarnation;
        unsafe {
            handoff.result.mark = routing_meta.data.mark;
            handoff.result.must = routing_meta.data.must;
            handoff.result.outbound = routing_meta.data.outbound;
            handoff.result.dscp = routing_meta.data.dscp;
        }
        handoff.result.decision_token = decision_token;
        handoff.result.mac.copy_from_slice(&pkt.ethh.src_addr);
        crate::auxiliary::publish_handoff(&pkt.tuples.five, scratch, policy == AuxPrep::Publish)
            .map_err(|_| TC_ACT_SHOT)?;
    }

    Ok(LAN_CONTINUE_REDIRECT as c_long)
}
