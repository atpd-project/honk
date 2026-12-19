//! `dae0peer` handoff and `dae0` reverse-redirect reply handling.

use core::{
    ffi::{c_long, c_void},
    mem, ptr,
};

use aya_ebpf::programs::TcContext;
use aya_ebpf_bindings::helpers::{bpf_ktime_get_ns, bpf_redirect, bpf_skb_store_bytes};
use honk_ebpf_common::{
    RedirectEntry, RedirectTuple, TPROXY_MARK, UdpDnsRoute, redirect_need::TuplesKey,
};
use network_types::eth::EthHdr;

use crate::{
    action::{TC_ACT_OK, TC_ACT_SHOT, TC_ACT_UNSPEC, Verdict},
    ctx::raw_skb,
    maps::{CLIENT_REPLY_TRACK, LISTEN_SOCKET_MAP, PKT_SCRATCH_KEY},
    sk,
    sk_lookup::{KEY_UDP4_BASE, KEY_UDP6_BASE, UDP_LISTENER_COUNT, UDP_LISTENER_MARKER},
    transport::{ETH_HLEN, ETH_P_IPV6, IPPROTO_UDP, ParsedPacket, parse_packet},
};

/// The client record for a UDP reply with no exact flow record. Replies from
/// honk's own link addresses come from the TPROXY listener and are never
/// forwarded to a client.
#[inline(always)]
fn client_reply_entry(pkt: &ParsedPacket, mut key: RedirectTuple) -> Option<RedirectEntry> {
    if pkt.l4proto != IPPROTO_UDP || pkt.tuples.five.src_ip.is_dae0_link() {
        return None;
    }
    unsafe { honk_ebpf_common::conn::zero_in_place_volatile(&raw mut key.dst_ip) };
    key.dst_port = 0;
    CLIENT_REPLY_TRACK
        .get_ptr(&key)
        .map(|entry| unsafe { *entry })
}

// #[inline(never)]: standalone program, no deep call chain.
#[inline(never)]
pub(super) fn do_tproxy_dae0peer_ingress(ctx: &TcContext) -> Verdict {
    // This private link accepts only same-skb handoffs from the LAN/WAN classifiers.
    let cb0 = unsafe { (*raw_skb(ctx)).cb[0] };
    if cb0 != TPROXY_MARK {
        return Err(TC_ACT_SHOT);
    }

    // TCP must resolve established/TIME_WAIT owners before sk_lookup selects a listener.
    let listener_l4proto = (unsafe { (*raw_skb(ctx)).cb[1] }) as u8;
    if listener_l4proto != 0 && listener_l4proto != IPPROTO_UDP {
        return Err(TC_ACT_SHOT);
    }
    let route_mark = unsafe { (*raw_skb(ctx)).cb[2] };
    let mark = if route_mark == 0 {
        TPROXY_MARK
    } else {
        // Ingress already parsed the packet; peer redirects may retain L3-only framing.
        if listener_l4proto != IPPROTO_UDP || UdpDnsRoute::from_mark(route_mark).is_none() {
            return Err(TC_ACT_SHOT);
        }
        route_mark
    };
    if listener_l4proto == IPPROTO_UDP {
        ctx.set_mark(mark);
        unsafe { (*raw_skb(ctx)).priority = (*raw_skb(ctx)).cb[3] };
    } else {
        // Restore only after the namespace crossing has scrubbed link metadata.
        let low = unsafe { (*raw_skb(ctx)).cb[3] };
        let high = unsafe { (*raw_skb(ctx)).cb[4] };
        if high & 0xff000000 != 0 {
            return Err(TC_ACT_SHOT);
        }
        ctx.set_mark(TPROXY_MARK | (low & 0x00ffffff));
        unsafe { (*raw_skb(ctx)).priority = (low >> 24) | (high << 8) };
    }
    // Redirected frames may still carry the original destination MAC.
    let _ = ctx.change_type(0);
    if listener_l4proto == IPPROTO_UDP {
        // Without the redirect site's marker the packet reaches sk_lookup unassigned.
        let marker = unsafe { (*raw_skb(ctx)).cb[4] };
        let key = udp_assign_key(ctx, marker);
        // BPF_PROG_TEST_RUN never runs at TC ingress, so assignment cannot take
        // effect there; fixtures read the chosen map key back from cb[4].
        #[cfg(feature = "routing-test")]
        unsafe {
            (*raw_skb(ctx)).cb[4] = key.unwrap_or(0)
        };
        if let Some(key) = key {
            let map_ptr = ptr::from_ref(&LISTEN_SOCKET_MAP).cast::<c_void>();
            let _ = sk::sk_assign_by_index(ctx, map_ptr, &key, 0);
        }
    }

    Ok(TC_ACT_OK)
}

/// Listener map key named by a redirect site's `cb[4]` marker.
#[inline(always)]
fn udp_assign_key(ctx: &TcContext, marker: u32) -> Option<u32> {
    let index = marker.wrapping_sub(UDP_LISTENER_MARKER);
    if index >= UDP_LISTENER_COUNT {
        return None;
    }
    let is_v6 = unsafe { (*raw_skb(ctx)).protocol as u16 } == ETH_P_IPV6.to_be();
    Some(if is_v6 {
        KEY_UDP6_BASE + index
    } else {
        KEY_UDP4_BASE + index
    })
}

const DAE0_REPLY_SHOT: i32 = -2;
const DAE0_REPLY_UNSPEC: i32 = -1;
const DAE0_REPLY_HIT: i32 = 0;
const DAE0_REPLY_CLIENT: i32 = 1;

#[inline(never)]
unsafe fn honk_dae0_renew_udp(
    canonical: *const TuplesKey,
    snapshot: *const crate::flow::ConnLifecycle,
    entry: *const RedirectEntry,
    now: u64,
) {
    crate::contrack::udp::renew_udp_reply(
        unsafe { &*canonical },
        unsafe { &*snapshot },
        unsafe { &*entry },
        now,
    );
}

#[inline(never)]
unsafe fn honk_dae0_client_reply(
    pkt_ptr: *const ParsedPacket,
    redirect_tuple: *const RedirectTuple,
    entry_out: *mut RedirectEntry,
) -> bool {
    match client_reply_entry(unsafe { &*pkt_ptr }, unsafe { *redirect_tuple }) {
        Some(client_entry) => {
            unsafe { *entry_out = client_entry };
            true
        }
        None => false,
    }
}

#[inline(never)]
unsafe fn honk_dae0_reverse_redirect(
    key: *const TuplesKey,
    redirect_tuple: *const RedirectTuple,
    now: u64,
    entry_out: *mut RedirectEntry,
) -> i32 {
    match crate::auxiliary::reverse_redirect(
        unsafe { &*key },
        unsafe { &*redirect_tuple },
        now,
        unsafe { &mut *entry_out },
    ) {
        Ok(true) => DAE0_REPLY_HIT,
        Ok(false) => DAE0_REPLY_CLIENT,
        Err(_) => DAE0_REPLY_SHOT,
    }
}

#[inline(never)]
unsafe fn honk_dae0_resolve_reply(
    pkt_ptr: *const ParsedPacket,
    entry_out: *mut RedirectEntry,
) -> i32 {
    let pkt = unsafe { &*pkt_ptr };
    let entry = unsafe { &mut *entry_out };
    let mut canonical_slot = mem::MaybeUninit::<TuplesKey>::uninit();
    unsafe { crate::contrack::init_reversed_tuples(&pkt.tuples.five, canonical_slot.as_mut_ptr()) };
    let canonical = unsafe { &*canonical_slot.as_ptr() };
    let now = unsafe { bpf_ktime_get_ns() };
    // Zeroed in place: a zero literal becomes a memset loop, and an `Option`
    // copies an uninitialised payload register the verifier rejects.
    let mut lc_slot = mem::MaybeUninit::<crate::flow::ConnLifecycle>::uninit();
    unsafe { honk_ebpf_common::conn::zero_in_place_volatile(lc_slot.as_mut_ptr()) };
    let has_lc = match crate::contrack::available_tuple_lifecycle(canonical, Some(now)) {
        Ok(Some(lc)) => {
            unsafe { lc_slot.as_mut_ptr().write(lc) };
            true
        }
        Ok(None) => false,
        Err(()) => return DAE0_REPLY_SHOT,
    };
    let lc_snapshot = unsafe { &*lc_slot.as_ptr() };
    let redirect_tuple = RedirectTuple::from_tuples(&pkt.tuples.five).reverse();

    match unsafe { honk_dae0_reverse_redirect(canonical, &redirect_tuple, now, entry) } {
        DAE0_REPLY_HIT => {
            if has_lc
                && pkt.l4proto == IPPROTO_UDP
                && !crate::contrack::is_short_lived_udp_traffic(canonical)
            {
                unsafe { honk_dae0_renew_udp(canonical, lc_snapshot, entry, now) };
            }
            DAE0_REPLY_HIT
        }
        DAE0_REPLY_CLIENT => {
            if unsafe { honk_dae0_client_reply(pkt_ptr, &redirect_tuple, entry_out) } {
                DAE0_REPLY_CLIENT
            } else {
                DAE0_REPLY_UNSPEC
            }
        }
        _ => DAE0_REPLY_SHOT,
    }
}

#[inline(always)]
pub(super) fn do_tproxy_dae0_ingress(ctx: &TcContext) -> Verdict {
    // Parse the complete reply tuple, then reverse it into the original
    // redirect direction.  Address-only keys alias concurrent TCP/UDP flows
    // sharing an IP pair; the map key must retain ports and protocol.
    let pkt = match PKT_SCRATCH_KEY.get_ptr_mut(0) {
        Some(ptr) => unsafe { &mut *ptr },
        None => return Err(TC_ACT_SHOT),
    };
    if parse_packet(ctx, ETH_HLEN, pkt) != 0 {
        return Err(TC_ACT_UNSPEC);
    }

    let mut entry_slot = mem::MaybeUninit::<RedirectEntry>::uninit();
    unsafe { honk_ebpf_common::conn::zero_in_place_volatile(entry_slot.as_mut_ptr()) };
    let entry = unsafe { &mut *entry_slot.as_mut_ptr() };
    match unsafe { honk_dae0_resolve_reply(pkt, entry) } {
        DAE0_REPLY_HIT => crate::stats::count_rx(ctx, entry.outbound),
        DAE0_REPLY_CLIENT => {}
        DAE0_REPLY_SHOT => return Err(TC_ACT_SHOT),
        _ => return Err(TC_ACT_UNSPEC),
    }

    // Restore the original LAN framing and redirect to its interface.
    //
    // Host-originated flows (from_wan != 0, e.g. gateway's own traffic out a
    // PPPoE WAN) have no LAN framing to restore: inject the reply into the
    // WAN interface's RX path (BPF_F_INGRESS) as PACKET_HOST so the local
    // stack accepts it, mirroring Go dae's tproxy_dae0_ingress.
    let dmac = entry.smac;
    let smac = entry.dmac;
    let from_wan = entry.from_wan;
    unsafe {
        bpf_skb_store_bytes(
            raw_skb(ctx),
            mem::offset_of!(EthHdr, src_addr) as u32,
            smac.as_ptr() as *const _,
            6,
            0,
        );
        bpf_skb_store_bytes(
            raw_skb(ctx),
            mem::offset_of!(EthHdr, dst_addr) as u32,
            dmac.as_ptr() as *const _,
            6,
            0,
        );
    }

    let pkt_type: u32 = if from_wan != 0 { 0 } else { 1 }; // PACKET_HOST : PACKET_OTHERHOST
    let flags: u64 = if from_wan != 0 { 1 } else { 0 }; // BPF_F_INGRESS
    let _ = ctx.skb.change_type(pkt_type);
    Ok(unsafe { bpf_redirect(entry.ifindex, flags) } as c_long)
}
