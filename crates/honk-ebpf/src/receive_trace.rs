//! Candidate skb metadata becomes evidence only at successful outer recvmsg exit.

use aya_ebpf::{
    Global,
    helpers::{bpf_get_current_pid_tgid, bpf_probe_read_kernel},
    macros::{fentry, fexit, kprobe, kretprobe, map},
    maps::HashMap,
    programs::{FEntryContext, FExitContext, ProbeContext, RetProbeContext},
};
use honk_ebpf_common::receive_trace::{
    RECEIVE_TRACE_BATCH_SIZE, RECEIVE_TRACE_SOCKETS, RECEIVE_TRACE_VALID, ReceiveTraceBatch,
};

#[unsafe(no_mangle)]
pub static RECEIVE_SOCK_COOKIE_OFFSET: Global<u32> = Global::new(0);
#[unsafe(no_mangle)]
pub static RECEIVE_SKB_PRIORITY_OFFSET: Global<u32> = Global::new(0);
#[unsafe(no_mangle)]
pub static RECEIVE_SKB_MARK_OFFSET: Global<u32> = Global::new(0);
#[unsafe(no_mangle)]
pub static RECEIVE_OWNER_TGID: Global<u32> = Global::new(0);

#[map]
pub static RECEIVE_TRACE: HashMap<u64, ReceiveTraceBatch> =
    HashMap::with_max_entries(RECEIVE_TRACE_SOCKETS, 0);

/// Stashes the active registered socket cookie per task between kprobe entry
/// (`udp_recvmsg`/`udpv6_recvmsg`) and kretprobe exits (`__skb_recv_udp` and outer return).
#[map]
pub static RECEIVE_TRACE_ACTIVE_COOKIE: HashMap<u64, u64> =
    HashMap::with_max_entries(RECEIVE_TRACE_SOCKETS, 0);

#[inline(always)]
fn state_by_cookie(cookie: u64) -> Option<*mut ReceiveTraceBatch> {
    if cookie == 0 {
        return None;
    }
    let state = RECEIVE_TRACE.get_ptr_mut(&cookie)?;
    (unsafe { (*state).active } != 0).then_some(state)
}

#[inline(always)]
fn state_with_cookie(sk: *const u8) -> Option<(u64, *mut ReceiveTraceBatch)> {
    // The hooks run for every UDP receive on the host.
    if sk.is_null() || (bpf_get_current_pid_tgid() >> 32) as u32 != RECEIVE_OWNER_TGID.load() {
        return None;
    }
    let cookie = unsafe {
        bpf_probe_read_kernel::<u64>(sk.add(RECEIVE_SOCK_COOKIE_OFFSET.load() as usize).cast())
    }
    .ok()?;
    state_by_cookie(cookie).map(|ptr| (cookie, ptr))
}

#[inline(always)]
fn state(sk: *const u8) -> Option<*mut ReceiveTraceBatch> {
    state_with_cookie(sk).map(|(_, ptr)| ptr)
}

#[inline(always)]
fn enter_batch(batch: &mut ReceiveTraceBatch, flags: i32) {
    let owner = bpf_get_current_pid_tgid();
    if batch.depth != 0 {
        batch.lost = 1;
        batch.depth = batch.depth.saturating_add(1);
        return;
    }
    batch.owner = owner;
    batch.depth = 1;
    batch.candidate.valid = 0;
    // PEEK and ERRQUEUE are never data-consumption witnesses.
    if flags & (0x2 | 0x2000) != 0 {
        batch.lost = 1;
    }
}

#[inline(always)]
fn enter(sk: *const u8, flags: i32) {
    let Some(ptr) = state(sk) else { return };
    enter_batch(unsafe { &mut *ptr }, flags);
}

#[inline(always)]
fn exit_batch(batch: &mut ReceiveTraceBatch, result: Result<i32, i32>) {
    if batch.depth == 0 || batch.owner != bpf_get_current_pid_tgid() {
        batch.lost = 1;
        return;
    }
    batch.depth -= 1;
    if batch.depth != 0 {
        return;
    }
    let Ok(length) = result else {
        batch.lost = 1;
        return;
    };
    // Test bit 31 via a volatile 32-bit read so LLVM emits `and 0x80000000; jne`
    // rather than `lsh 32; arsh 32; jsgt`, which mishandles -EAGAIN on Linux 6.1.
    let raw_len_slot = length as u32;
    let raw_length = unsafe { core::ptr::read_volatile(&raw_len_slot) };
    if raw_length & 0x8000_0000 != 0 {
        batch.candidate.valid = 0;
        return;
    }
    let index = batch.count as usize;
    if index >= RECEIVE_TRACE_BATCH_SIZE {
        batch.lost = 1;
        return;
    }
    // Zero bytes is a successfully consumed datagram, not an empty batch.
    batch.candidate.length = length as u32;
    batch.packets[index] = batch.candidate;
    batch.count += 1;
    batch.candidate.valid = 0;
}

#[inline(always)]
fn exit(sk: *const u8, result: Result<i32, i32>) {
    let Some(ptr) = state(sk) else { return };
    exit_batch(unsafe { &mut *ptr }, result);
}

#[inline(always)]
fn record_candidate(batch: &mut ReceiveTraceBatch, skb: Result<*const u8, i32>) {
    if batch.depth != 1 || batch.owner != bpf_get_current_pid_tgid() {
        batch.lost = 1;
        return;
    }
    // A checksum-discarded candidate is overwritten by the next helper return.
    batch.candidate.valid = 0;
    let Ok(skb) = skb else {
        return;
    };
    if skb.is_null() || skb as usize >= usize::MAX - 4095 {
        return;
    }
    let priority = unsafe {
        bpf_probe_read_kernel::<u32>(skb.add(RECEIVE_SKB_PRIORITY_OFFSET.load() as usize).cast())
    };
    let mark = unsafe {
        bpf_probe_read_kernel::<u32>(skb.add(RECEIVE_SKB_MARK_OFFSET.load() as usize).cast())
    };
    if let (Ok(priority), Ok(mark)) = (priority, mark) {
        batch.candidate.priority = priority;
        batch.candidate.mark = mark;
        batch.candidate.valid = RECEIVE_TRACE_VALID;
    }
}

#[fentry]
pub fn honk_udp_receive_enter(ctx: FEntryContext) -> u32 {
    enter(ctx.arg(0), ctx.arg(3));
    0
}

#[fentry]
pub fn honk_udp6_receive_enter(ctx: FEntryContext) -> u32 {
    enter(ctx.arg(0), ctx.arg(3));
    0
}

#[fexit]
pub fn honk_udp_receive_exit(ctx: FExitContext) -> u32 {
    exit(ctx.arg(0), ctx.ret());
    0
}

#[fexit]
pub fn honk_udp6_receive_exit(ctx: FExitContext) -> u32 {
    exit(ctx.arg(0), ctx.ret());
    0
}

#[fexit]
pub fn honk_udp_receive_candidate(ctx: FExitContext) -> u32 {
    let Some(ptr) = state(ctx.arg(0)) else {
        return 0;
    };
    record_candidate(unsafe { &mut *ptr }, ctx.ret::<*const u8>());
    0
}

#[inline(always)]
fn kprobe_enter(ctx: &ProbeContext) {
    let Some(sk) = ctx.arg::<*const u8>(0) else {
        return;
    };
    let Some(flags) = ctx.arg::<i32>(3) else {
        return;
    };
    let Some((cookie, ptr)) = state_with_cookie(sk) else {
        return;
    };
    let batch = unsafe { &mut *ptr };
    enter_batch(batch, flags);
    if batch.depth == 1 {
        let owner = bpf_get_current_pid_tgid();
        if RECEIVE_TRACE_ACTIVE_COOKIE.insert(&owner, &cookie, 0).is_err() {
            batch.lost = 1;
        }
    }
}

#[inline(always)]
fn kprobe_exit(ctx: &RetProbeContext) {
    let owner = bpf_get_current_pid_tgid();
    let Some(cookie_ptr) = RECEIVE_TRACE_ACTIVE_COOKIE.get_ptr(&owner) else {
        return;
    };
    let cookie = unsafe { *cookie_ptr };
    let Some(ptr) = state_by_cookie(cookie) else {
        let _ = RECEIVE_TRACE_ACTIVE_COOKIE.remove(&owner);
        return;
    };
    let batch = unsafe { &mut *ptr };
    exit_batch(batch, Ok(ctx.ret::<i32>()));
    if batch.depth == 0 {
        let _ = RECEIVE_TRACE_ACTIVE_COOKIE.remove(&owner);
    }
}

#[kprobe]
pub fn honk_udp_kprobe_enter(ctx: ProbeContext) -> u32 {
    kprobe_enter(&ctx);
    0
}

#[kprobe]
pub fn honk_udp6_kprobe_enter(ctx: ProbeContext) -> u32 {
    kprobe_enter(&ctx);
    0
}

#[kretprobe]
pub fn honk_udp_kretprobe_exit(ctx: RetProbeContext) -> u32 {
    kprobe_exit(&ctx);
    0
}

#[kretprobe]
pub fn honk_udp6_kretprobe_exit(ctx: RetProbeContext) -> u32 {
    kprobe_exit(&ctx);
    0
}

#[kretprobe]
pub fn honk_udp_kretprobe_candidate(ctx: RetProbeContext) -> u32 {
    let owner = bpf_get_current_pid_tgid();
    if (owner >> 32) as u32 != RECEIVE_OWNER_TGID.load() {
        return 0;
    }
    let Some(cookie_ptr) = RECEIVE_TRACE_ACTIVE_COOKIE.get_ptr(&owner) else {
        return 0;
    };
    let cookie = unsafe { *cookie_ptr };
    let Some(ptr) = state_by_cookie(cookie) else {
        return 0;
    };
    record_candidate(unsafe { &mut *ptr }, Ok(ctx.ret::<*const u8>()));
    0
}
