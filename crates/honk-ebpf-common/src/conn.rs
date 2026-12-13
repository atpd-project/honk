use crate::{RoutingMeta, TASK_COMM_LEN};
use network_types::{
    eth::EthHdr,
    icmp::Icmpv6Hdr,
    ip::{Ipv4Hdr, Ipv6Hdr},
    tcp::TcpHdr,
    udp::UdpHdr,
};

/// Stable tuple-map element; payload snapshots and mutations hold the native lock.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FlowMapValue<T> {
    pub lock: aya_ebpf_bindings::bindings::bpf_spin_lock,
    pub padding: u32,
    pub value: T,
}

impl<T> FlowMapValue<T> {
    pub const fn new(value: T) -> Self {
        Self {
            lock: aya_ebpf_bindings::bindings::bpf_spin_lock { val: 0 },
            padding: 0,
            value,
        }
    }
}

impl<T: Default> Default for FlowMapValue<T> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

// SAFETY: Only these payloads have an audited padding-free wrapper layout.
// A generic T: Pod could require alignment greater than the eight-byte prefix.
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(target_arch = "bpf")
))]
unsafe impl aya::Pod for FlowMapValue<ConnState> {}
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(target_arch = "bpf")
))]
unsafe impl aya::Pod for FlowMapValue<crate::RedirectEntry> {}
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(target_arch = "bpf")
))]
unsafe impl aya::Pod for FlowMapValue<crate::RoutingHandoffEntry> {}

/// Connection-state payload stored inside [`FlowMapValue`] in CONN_STATE_MAP.
/// Used by both eBPF programs (for conntrack/lifecycle) and userspace janitor
/// (for cleanup).  All fields are repr(C) so the binary layout is identical
/// regardless of compiler or target triple.
///
/// Layout (repr(C), total 72 bytes):
///   offset 0:  is_wan_ingress_direction: u8
///   offset 1:  state: u8 (`TcpState` for TCP, `UdpDecisionState` for UDP)
///   offset 2:  tcp_syn_flags: u16 (ORIGINAL_INTERCEPT eligibility)
///   offset 4:  decision_token: u32 (nonzero only for staged UDP flows)
///   offset 8:  last_seen_ns: u64 (monotonic timestamp from bpf_ktime_get_ns)
///   offset 16: meta: RoutingMeta (cached routing decision)
///   offset 24: mac: [u8; 6] (source MAC)
///   offset 30: padding: [u8; 2]
///   offset 32: pname: [u8; TASK_COMM_LEN] (process name)
///   offset 48: pid: u32
///   offset 52: trace_id: u32 (immutable route witness, independent of decision_token)
///   offset 56: incarnation: u64 (generation-owned identity, independent of UDP tokens)
///   offset 64: tcp_syn_isn: u32 (host-order original sequence, including zero)
///   offset 68: reserved: u32 (always zero)
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ConnState {
    pub is_wan_ingress_direction: u8,
    pub state: u8,
    pub tcp_syn_flags: u16,
    pub decision_token: u32,
    pub last_seen_ns: u64,
    pub meta: RoutingMeta,
    pub mac: [u8; 6],
    pub padding: [u8; 2],
    pub pname: [u8; TASK_COMM_LEN],
    pub pid: u32,
    pub trace_id: u32,
    pub incarnation: u64,
    pub tcp_syn_isn: u32,
    pub reserved: u32,
}

const _CONN_STATE_SIZE: () = assert!(core::mem::size_of::<ConnState>() == 72);
const _CONN_STATE_ALIGN: () = assert!(core::mem::align_of::<ConnState>() == 8);
const _CONN_STATE_DIRECTION_OFFSET: () =
    assert!(core::mem::offset_of!(ConnState, is_wan_ingress_direction) == 0);
const _CONN_STATE_STATE_OFFSET: () = assert!(core::mem::offset_of!(ConnState, state) == 1);
const _: () = assert!(core::mem::offset_of!(ConnState, tcp_syn_flags) == 2);
const _CONN_STATE_TOKEN_OFFSET: () = assert!(core::mem::offset_of!(ConnState, decision_token) == 4);
const _CONN_STATE_LAST_SEEN_OFFSET: () =
    assert!(core::mem::offset_of!(ConnState, last_seen_ns) == 8);
const _CONN_STATE_META_OFFSET: () = assert!(core::mem::offset_of!(ConnState, meta) == 16);
const _CONN_STATE_MAC_OFFSET: () = assert!(core::mem::offset_of!(ConnState, mac) == 24);
const _CONN_STATE_PADDING_OFFSET: () = assert!(core::mem::offset_of!(ConnState, padding) == 30);
const _CONN_STATE_PNAME_OFFSET: () = assert!(core::mem::offset_of!(ConnState, pname) == 32);
const _CONN_STATE_PID_OFFSET: () = assert!(core::mem::offset_of!(ConnState, pid) == 48);
const _: () = assert!(core::mem::offset_of!(ConnState, trace_id) == 52);
const _: () = assert!(core::mem::offset_of!(ConnState, incarnation) == 56);
const _: () = assert!(core::mem::offset_of!(ConnState, tcp_syn_isn) == 64);
const _: () = assert!(core::mem::offset_of!(ConnState, reserved) == 68);

/// The original forward SYN committed both handoff and redirect before delivery.
/// Native/direct and failed/incomplete publications never set this eligibility bit.
pub const TCP_SYN_ORIGINAL_INTERCEPT: u16 = 1 << 0;

const _: () = assert!(core::mem::offset_of!(FlowMapValue<ConnState>, lock) == 0);
const _: () = assert!(core::mem::offset_of!(FlowMapValue<ConnState>, value) == 8);
const _: () = assert!(core::mem::size_of::<FlowMapValue<ConnState>>() == 80);
const _: () = assert!(core::mem::size_of::<FlowMapValue<crate::RedirectEntry>>() == 48);
const _: () =
    assert!(core::mem::size_of::<FlowMapValue<crate::redirect_need::RoutingHandoffEntry>>() == 80);

// Matches the C enum bpf_stats_key.
// The C enum's underlying type defaults to int (32-bit); use u32 for compatibility.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BpfStatsKey {
    UdpConnOverflow = 0,
    TcpConnOverflow = 1,
    RedirectTrackInsertFailure = 2,
    RoutingHandoffInsertFailure = 3,
    SocketIdentityCaptureFailure = 4,
    TcpChildProofStorageFailure = 5,
    TcpPublisherClaimFailure = 6,
    NewFlowRateLimited = 7,
    UdpReverseLearningSuspended = 8,
    TcpFlowsAdmitted = 9,
    UdpFlowsAdmitted = 10,
    SkLookupAssigns = 11,
    SkLookupFailures = 12,
    FragmentVerdictHits = 13,
    FragmentVerdictRecords = 14,
}

impl BpfStatsKey {
    pub const ALL: [Self; 15] = [
        Self::UdpConnOverflow,
        Self::TcpConnOverflow,
        Self::RedirectTrackInsertFailure,
        Self::RoutingHandoffInsertFailure,
        Self::SocketIdentityCaptureFailure,
        Self::TcpChildProofStorageFailure,
        Self::TcpPublisherClaimFailure,
        Self::NewFlowRateLimited,
        Self::UdpReverseLearningSuspended,
        Self::TcpFlowsAdmitted,
        Self::UdpFlowsAdmitted,
        Self::SkLookupAssigns,
        Self::SkLookupFailures,
        Self::FragmentVerdictHits,
        Self::FragmentVerdictRecords,
    ];
    pub const COUNT: u32 = Self::ALL.len() as u32;

    pub const fn label(self) -> &'static str {
        match self {
            Self::UdpConnOverflow => "udp_conn_overflow",
            Self::TcpConnOverflow => "tcp_conn_overflow",
            Self::RedirectTrackInsertFailure => "redirect_track_insert_failure",
            Self::RoutingHandoffInsertFailure => "routing_handoff_insert_failure",
            Self::SocketIdentityCaptureFailure => "socket_identity_capture_failure",
            Self::TcpChildProofStorageFailure => "tcp_child_proof_storage_failure",
            Self::TcpPublisherClaimFailure => "tcp_publisher_claim_failure",
            Self::NewFlowRateLimited => "new_flow_rate_limited",
            Self::UdpReverseLearningSuspended => "udp_reverse_learning_suspended",
            Self::TcpFlowsAdmitted => "tcp_flows_admitted",
            Self::UdpFlowsAdmitted => "udp_flows_admitted",
            Self::SkLookupAssigns => "sk_lookup_assigns",
            Self::SkLookupFailures => "sk_lookup_failures",
            Self::FragmentVerdictHits => "fragment_verdict_hits",
            Self::FragmentVerdictRecords => "fragment_verdict_records",
        }
    }
}

/// New flows (pure SYN, first non-DNS UDP packet, first packet of an uncached
/// UDP/53 tuple) one LAN source may start per second on each CPU before further
/// attempts are dropped.
pub const NEW_FLOW_LIMIT_PER_CPU_SECOND: u32 = 8192;

/// How long a redirected or blocked first fragment condemns the rest of its datagram.
pub const FRAGMENT_VERDICT_TTL_NS: u64 = 30_000_000_000;

/// Identity of one IP datagram under reassembly; every byte is initialized.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FragmentKey {
    pub src_ip: crate::dae_ip::In6Addr,
    pub dst_ip: crate::dae_ip::In6Addr,
    pub id: u32,
    pub l4proto: u8,
    pub padding: [u8; 3],
}

/// First-fragment outcome that later fragments of the same datagram inherit.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FragmentVerdict {
    pub verdict: u32,
    pub padding: u32,
    pub ktime_ns: u64,
}

const _: () = assert!(core::mem::size_of::<FragmentKey>() == 40);
const _: () = assert!(core::mem::size_of::<FragmentVerdict>() == 16);

/// CONN_STATE_MAP capacity, shared by the eBPF map and userspace pressure gauge.
pub const MAX_CONN_STATE_NUM: u32 = 65536 * 8;

/// Conn-state entry timeouts used by the eBPF datapath and userspace janitor.
/// TCP ACTIVE expiry is a userspace-only backstop for unowned state; the
/// datapath expires only CLOSING state. UDP remains a 120-second backstop.
pub const TCP_CONN_STATE_ESTABLISHED_TIMEOUT_NS: u64 = 120_000_000_000; // 120 s
pub const TCP_CONN_STATE_CLOSING_TIMEOUT_NS: u64 = 10_000_000_000; // 10 s
pub const UDP_CONN_STATE_TIMEOUT_NS: u64 = 120_000_000_000; // 120 s backstop

/// Auxiliary tuple-metadata expiry shared by the datapath, retirement and janitor.
pub const ROUTING_HANDOFF_TIMEOUT_NS: u64 = 30_000_000_000;
pub const REDIRECT_TRACK_TIMEOUT_NS: u64 = 120_000_000_000;

/// UDP traffic in either port-53 direction does not own ordinary conn-state.
#[inline(always)]
pub const fn is_stateless_udp_ports(src_port: u16, dst_port: u16) -> bool {
    src_port == 53 || dst_port == 53
}

/// Slots of the `CONN_STATE_OCCUPANCY` per-CPU array: the datapath's
/// cumulative successful inserts / deletes into CONN_STATE_MAP.  Userspace
/// derives the live occupancy estimate as
/// `inserts - ebpf_deletes - janitor_deletes`, recalibrated against the exact
/// count on every janitor sweep.
pub const OCCUPANCY_INSERTS: u32 = 0;
pub const OCCUPANCY_EBPF_DELETES: u32 = 1;

/// Slots of the `AUX_OCCUPANCY` per-CPU array: cumulative successful NOEXIST
/// inserts into REDIRECT_TRACK / ROUTING_HANDOFF_MAP. The datapath never
/// deletes these elements, so userspace derives live occupancy as
/// `inserts - userspace deletes`, including retirement and UDP decision commits.
pub const AUX_OCCUPANCY_REDIRECT_INSERTS: u32 = 0;
pub const AUX_OCCUPANCY_HANDOFF_INSERTS: u32 = 1;

#[repr(C)]
#[derive(Clone, Copy)]
pub enum TcpState {
    TcpStateActive = 0,
    TcpStateClosing = 1,
}

/// Protocol-specific state stored in [`ConnState::state`] for UDP entries.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpDecisionState {
    None = 0,
    Preparing = 1,
    Pending = 2,
    DirectArmed = 3,
    Proxy = 4,
    Block = 5,
    Aborted = 6,
}

const _UDP_DECISION_STATE_SIZE: () = assert!(core::mem::size_of::<UdpDecisionState>() == 1);
const _UDP_DECISION_STATE_VALUES: () = assert!(
    UdpDecisionState::None as u8 == 0
        && UdpDecisionState::Preparing as u8 == 1
        && UdpDecisionState::Pending as u8 == 2
        && UdpDecisionState::DirectArmed as u8 == 3
        && UdpDecisionState::Proxy as u8 == 4
        && UdpDecisionState::Block as u8 == 5
        && UdpDecisionState::Aborted as u8 == 6
);

/// Persistent allocator value shared by the BPF sequence map and userspace.
/// `next` is the full raw token so older binaries can resume allocation after
/// a rollback; `exhausted` retains their ABI and is set only at the final token.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct UdpDecisionSequence {
    pub lock: aya_ebpf_bindings::bindings::bpf_spin_lock,
    pub next: u32,
    pub exhausted: u32,
}

impl Default for UdpDecisionSequence {
    fn default() -> Self {
        Self {
            lock: aya_ebpf_bindings::bindings::bpf_spin_lock { val: 0 },
            next: 0,
            exhausted: 0,
        }
    }
}

const _UDP_DECISION_SEQUENCE_SIZE: () = assert!(core::mem::size_of::<UdpDecisionSequence>() == 12);
const _UDP_DECISION_SEQUENCE_ALIGN: () = assert!(core::mem::align_of::<UdpDecisionSequence>() == 4);
const _UDP_DECISION_SEQUENCE_LOCK_OFFSET: () =
    assert!(core::mem::offset_of!(UdpDecisionSequence, lock) == 0);
const _UDP_DECISION_SEQUENCE_NEXT_OFFSET: () =
    assert!(core::mem::offset_of!(UdpDecisionSequence, next) == 4);
const _UDP_DECISION_SEQUENCE_EXHAUSTED_OFFSET: () =
    assert!(core::mem::offset_of!(UdpDecisionSequence, exhausted) == 8);

/// The SYN skb carrier has 56 bits; never truncate a wider allocation domain.
pub const FLOW_INCARNATION_MAX: u64 = (1 << 56) - 1;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FlowIncarnationSequence {
    pub lock: aya_ebpf_bindings::bindings::bpf_spin_lock,
    pub padding: u32,
    pub next: u64,
}

impl Default for FlowIncarnationSequence {
    fn default() -> Self {
        Self {
            lock: aya_ebpf_bindings::bindings::bpf_spin_lock { val: 0 },
            padding: 0,
            next: 0,
        }
    }
}

const _: () = assert!(core::mem::size_of::<FlowIncarnationSequence>() == 16);
const _: () = assert!(core::mem::align_of::<FlowIncarnationSequence>() == 8);
const _: () = assert!(core::mem::offset_of!(FlowIncarnationSequence, lock) == 0);
const _: () = assert!(core::mem::offset_of!(FlowIncarnationSequence, padding) == 4);
const _: () = assert!(core::mem::offset_of!(FlowIncarnationSequence, next) == 8);

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RetirementFence {
    pub owner: u64,
    pub decision_token: u32,
    pub padding: u32,
}

const _: () = assert!(core::mem::size_of::<RetirementFence>() == 16);
const _: () = assert!(core::mem::align_of::<RetirementFence>() == 8);
const _: () = assert!(core::mem::offset_of!(RetirementFence, owner) == 0);
const _: () = assert!(core::mem::offset_of!(RetirementFence, decision_token) == 8);
const _: () = assert!(core::mem::offset_of!(RetirementFence, padding) == 12);

#[inline(always)]
pub fn tcp_conn_state_expired(state: &ConnState, elapsed_ns: u64) -> bool {
    state.state == TcpState::TcpStateClosing as u8 && elapsed_ns > TCP_CONN_STATE_CLOSING_TIMEOUT_NS
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ParseTransportCtx {
    pub ethh: EthHdr,         // struct ethhdr
    pub iph: Ipv4Hdr,         // struct ipv4hdr
    pub ipv6h: Ipv6Hdr,       // struct ipv6hdr
    pub icmp6h: Icmpv6Hdr,    // struct icmp6hdr
    pub tcph: TcpHdr,         // struct tcphdr
    pub udph: UdpHdr,         // struct udphdr
    pub ihl: u8,              // IP header length in 4-byte units
    pub l4proto: u8,          // Actual L4 protocol
    pub listener_l4proto: u8, // Listener protocol
    pub is_fragmented: u8,
    pub frag_id: u32, // IPv4 identification or IPv6 fragment identification, host order
}

const _: () = {
    assert!(core::mem::align_of::<ParseTransportCtx>() >= 4);
    assert!(core::mem::offset_of!(ParseTransportCtx, ethh) % 4 == 0);
    assert!(core::mem::offset_of!(ParseTransportCtx, iph) % 4 == 2);
    assert!(core::mem::offset_of!(ParseTransportCtx, ipv6h) % 4 == 2);
    assert!(core::mem::offset_of!(ParseTransportCtx, icmp6h) % 4 == 2);
    assert!(core::mem::offset_of!(ParseTransportCtx, tcph) % 4 == 2);
    assert!(core::mem::offset_of!(ParseTransportCtx, udph) % 4 == 2);
};

macro_rules! write_volatile_zeros {
    ($base:expr, $size:expr, $word:ty; $($offset:expr),+ $(,)?) => {
        $(
            #[allow(clippy::int_plus_one)]
            if $offset + core::mem::size_of::<$word>() <= $size {
                $base.add($offset).cast::<$word>().write_volatile(0);
            }
        )+
    };
}

macro_rules! write_volatile_u32_zeros {
    ($base:expr, $size:expr, $prefix:expr; $($offset:expr),+ $(,)?) => {
        $(
            if $prefix + $offset + core::mem::size_of::<u32>() <= $size {
                $base.add($prefix + $offset).cast::<u32>().write_volatile(0);
            }
        )+
    };
}

macro_rules! zero_in_place_volatile_impl {
    ($ptr:expr, $align:expr, $type:ty) => {{
        const {
            assert!(core::mem::size_of::<$type>() != 0);
            assert!(core::mem::size_of::<$type>() <= 128);
        }

        let base = $ptr.cast::<u8>();
        let size = core::mem::size_of::<$type>();
        let align = $align;
        unsafe {
            if align >= 8 {
                write_volatile_zeros!(
                    base, size, u64;
                    0, 8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 88, 96, 104, 112, 120
                );
            } else if align >= 4 {
                write_volatile_zeros!(
                    base, size, u32;
                    0, 4, 8, 12, 16, 20, 24, 28, 32, 36, 40, 44, 48, 52, 56, 60,
                    64, 68, 72, 76, 80, 84, 88, 92, 96, 100, 104, 108, 112, 116, 120, 124
                );
            } else if align >= 2 {
                write_volatile_zeros!(
                    base, size, u16;
                    0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 26, 28, 30,
                    32, 34, 36, 38, 40, 42, 44, 46, 48, 50, 52, 54, 56, 58, 60, 62,
                    64, 66, 68, 70, 72, 74, 76, 78, 80, 82, 84, 86, 88, 90, 92, 94,
                    96, 98, 100, 102, 104, 106, 108, 110, 112, 114, 116, 118, 120, 122,
                    124, 126
                );
            } else {
                write_volatile_zeros!(
                    base, size, u8;
                    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
                    16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
                    32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
                    48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63,
                    64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79,
                    80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95,
                    96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109,
                    110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123,
                    124, 125, 126, 127
                );
            }
        }
    }};
}

/// Zero one fixed-size eBPF value without letting LLVM emit a loop.
///
/// # Safety
///
/// `T` must have a valid all-zero representation and a size in `1..=128`.
/// `ptr` must be non-null, aligned for `T`, and valid for exclusive writes of
/// exactly `size_of::<T>()` bytes. No alias may observe the value until every
/// volatile store has completed.
#[inline(always)]
pub unsafe fn zero_in_place_volatile<T: Copy>(ptr: *mut T) {
    zero_in_place_volatile_impl!(ptr, core::mem::align_of::<T>(), T);
}

/// Zero one fixed-size value with aligned u32 stores at a proven field address.
///
/// # Safety
///
/// The requirements of [`zero_in_place_volatile`] apply. `ADDRESS_MOD_4` must
/// equal the pointer address modulo four and be zero or two. The value size
/// must be even.
#[inline(always)]
pub unsafe fn zero_in_place_volatile_u32<T: Copy, const ADDRESS_MOD_4: usize>(ptr: *mut T) {
    const {
        assert!(core::mem::size_of::<T>() != 0);
        assert!(core::mem::size_of::<T>() <= 128);
        assert!(core::mem::size_of::<T>().is_multiple_of(2));
        assert!(ADDRESS_MOD_4 == 0 || ADDRESS_MOD_4 == 2);
    }

    let base = ptr.cast::<u8>();
    let size = core::mem::size_of::<T>();
    let prefix = (4 - ADDRESS_MOD_4) % 4;
    unsafe {
        if prefix == 2 {
            base.cast::<u16>().write_volatile(0);
        }
        write_volatile_u32_zeros!(
            base, size, prefix;
            0, 4, 8, 12, 16, 20, 24, 28, 32, 36, 40, 44, 48, 52, 56, 60,
            64, 68, 72, 76, 80, 84, 88, 92, 96, 100, 104, 108, 112, 116, 120, 124
        );
        if (size - prefix) % 4 == 2 {
            base.add(size - 2).cast::<u16>().write_volatile(0);
        }
    }
}

// Every field is counted, including explicit padding and the lock's u32 value.
const _: () = {
    use aya_ebpf_bindings::bindings::bpf_spin_lock;
    use core::mem::size_of;
    assert!(size_of::<bpf_spin_lock>() == size_of::<u32>());
    assert!(
        size_of::<ConnState>()
            == 1 + 1
                + 2
                + 4
                + 8
                + size_of::<RoutingMeta>()
                + 6
                + 2
                + TASK_COMM_LEN
                + 4
                + 4
                + 8
                + 4
                + 4
    );
    assert!(size_of::<UdpDecisionSequence>() == size_of::<bpf_spin_lock>() + 4 + 4);
    assert!(size_of::<FlowIncarnationSequence>() == size_of::<bpf_spin_lock>() + 4 + 8);
    assert!(size_of::<RetirementFence>() == 8 + 4 + 4);
    assert!(size_of::<FragmentKey>() == 16 + 16 + 4 + 1 + 3);
    assert!(size_of::<FragmentVerdict>() == 4 + 4 + 8);
    assert!(
        size_of::<FlowMapValue<ConnState>>()
            == size_of::<bpf_spin_lock>() + 4 + size_of::<ConnState>()
    );
    assert!(
        size_of::<FlowMapValue<crate::RedirectEntry>>()
            == size_of::<bpf_spin_lock>() + 4 + size_of::<crate::RedirectEntry>()
    );
    assert!(
        size_of::<FlowMapValue<crate::RoutingHandoffEntry>>()
            == size_of::<bpf_spin_lock>() + 4 + size_of::<crate::RoutingHandoffEntry>()
    );
};

// SAFETY: The sums above exclude implicit padding. RoutingMeta and In6Addr
// recursively contain only full-width integer variants; all other leaves are
// integer scalars/arrays. State and flag fields are integers, not Rust enums.
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(target_arch = "bpf")
))]
unsafe impl aya::Pod for ConnState {}
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(target_arch = "bpf")
))]
unsafe impl aya::Pod for UdpDecisionSequence {}
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(target_arch = "bpf")
))]
unsafe impl aya::Pod for FlowIncarnationSequence {}
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(target_arch = "bpf")
))]
unsafe impl aya::Pod for RetirementFence {}
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(target_arch = "bpf")
))]
unsafe impl aya::Pod for FragmentKey {}
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(target_arch = "bpf")
))]
unsafe impl aya::Pod for FragmentVerdict {}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C, align(8))]
    #[derive(Clone, Copy)]
    struct Aligned8([u8; 24]);

    #[repr(C, align(4))]
    #[derive(Clone, Copy)]
    struct Aligned4([u8; 12]);

    #[repr(C, align(2))]
    #[derive(Clone, Copy)]
    struct Aligned2([u8; 6]);

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Aligned1([u8; 3]);

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct EvenAligned1([u8; 6]);

    #[repr(C, align(8))]
    #[derive(Clone, Copy)]
    struct FullAligned8([u8; 128]);

    #[repr(C, align(4))]
    #[derive(Clone, Copy)]
    struct FullAligned4([u8; 128]);

    #[repr(C, align(2))]
    #[derive(Clone, Copy)]
    struct FullAligned2([u8; 128]);

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct FullAligned1([u8; 128]);

    fn assert_volatile_zero_stays_within_value<T: Copy>(zero: unsafe fn(*mut T)) {
        #[repr(C, align(8))]
        struct Guarded<T> {
            before: [u8; 16],
            value: T,
            after: [u8; 16],
        }

        let mut guarded = core::mem::MaybeUninit::<Guarded<T>>::uninit();
        unsafe {
            guarded
                .as_mut_ptr()
                .cast::<u8>()
                .write_bytes(0xa5, core::mem::size_of::<Guarded<T>>());
            let value = core::ptr::addr_of_mut!((*guarded.as_mut_ptr()).value);
            zero(value);

            let start = guarded.as_ptr().cast::<u8>();
            let value_start = value.cast::<u8>().offset_from(start) as usize;
            let value_end = value_start + core::mem::size_of::<T>();
            let bytes = core::slice::from_raw_parts(start, core::mem::size_of::<Guarded<T>>());
            assert!(bytes[..value_start].iter().all(|byte| *byte == 0xa5));
            assert!(bytes[value_start..value_end].iter().all(|byte| *byte == 0));
            assert!(bytes[value_end..].iter().all(|byte| *byte == 0xa5));
        }
    }

    #[test]
    fn volatile_zero_covers_fixed_alignment_widths_without_overwrite() {
        assert_volatile_zero_stays_within_value::<Aligned8>(zero_in_place_volatile::<Aligned8>);
        assert_volatile_zero_stays_within_value::<Aligned4>(zero_in_place_volatile::<Aligned4>);
        assert_volatile_zero_stays_within_value::<Aligned2>(zero_in_place_volatile::<Aligned2>);
        assert_volatile_zero_stays_within_value::<Aligned1>(zero_in_place_volatile::<Aligned1>);
        assert_volatile_zero_stays_within_value::<FullAligned8>(
            zero_in_place_volatile::<FullAligned8>,
        );
        assert_volatile_zero_stays_within_value::<FullAligned4>(
            zero_in_place_volatile::<FullAligned4>,
        );
        assert_volatile_zero_stays_within_value::<FullAligned2>(
            zero_in_place_volatile::<FullAligned2>,
        );
        assert_volatile_zero_stays_within_value::<FullAligned1>(
            zero_in_place_volatile::<FullAligned1>,
        );
    }

    #[test]
    fn volatile_zero_uses_proven_u32_slots_without_overwrite() {
        assert_volatile_zero_stays_within_value::<EvenAligned1>(
            zero_in_place_volatile_u32::<EvenAligned1, 0>,
        );
        assert_volatile_zero_stays_within_value::<FullAligned1>(
            zero_in_place_volatile_u32::<FullAligned1, 0>,
        );

        #[repr(C, align(4))]
        struct Shifted<T> {
            before: [u8; 2],
            value: T,
            after: [u8; 16],
        }

        unsafe fn assert_shifted<T: Copy>() {
            let mut guarded = core::mem::MaybeUninit::<Shifted<T>>::uninit();
            unsafe {
                guarded
                    .as_mut_ptr()
                    .cast::<u8>()
                    .write_bytes(0xa5, core::mem::size_of::<Shifted<T>>());
                let value = core::ptr::addr_of_mut!((*guarded.as_mut_ptr()).value);
                assert_eq!(value.addr() % 4, 2);
                zero_in_place_volatile_u32::<T, 2>(value);

                let start = guarded.as_ptr().cast::<u8>();
                let value_start = value.cast::<u8>().offset_from(start) as usize;
                let value_end = value_start + core::mem::size_of::<T>();
                let bytes = core::slice::from_raw_parts(start, core::mem::size_of::<Shifted<T>>());
                assert!(bytes[..value_start].iter().all(|byte| *byte == 0xa5));
                assert!(bytes[value_start..value_end].iter().all(|byte| *byte == 0));
                assert!(bytes[value_end..].iter().all(|byte| *byte == 0xa5));
            }
        }

        unsafe {
            assert_shifted::<EvenAligned1>();
            assert_shifted::<FullAligned1>();
        }
    }

    #[test]
    fn tcp_active_never_expires() {
        let state = ConnState {
            state: TcpState::TcpStateActive as u8,
            ..Default::default()
        };

        assert!(!tcp_conn_state_expired(&state, u64::MAX));
    }

    #[test]
    fn tcp_closing_uses_strict_timeout() {
        let state = ConnState {
            state: TcpState::TcpStateClosing as u8,
            ..Default::default()
        };

        assert!(!tcp_conn_state_expired(
            &state,
            TCP_CONN_STATE_CLOSING_TIMEOUT_NS
        ));
        assert!(tcp_conn_state_expired(
            &state,
            TCP_CONN_STATE_CLOSING_TIMEOUT_NS + 1
        ));
    }

    #[test]
    fn udp_state_and_token_share_the_conn_state_without_aliasing() {
        let mut state = ConnState {
            state: UdpDecisionState::Pending as u8,
            ..Default::default()
        };
        state.decision_token = 0x7fff_ffff;

        assert_eq!(state.state, UdpDecisionState::Pending as u8);
        assert_eq!(state.decision_token, 0x7fff_ffff);
        assert_eq!(UdpDecisionState::None as u8, TcpState::TcpStateActive as u8);
        assert_eq!(
            UdpDecisionState::Preparing as u8,
            TcpState::TcpStateClosing as u8
        );
    }
}
