//! UDP flow ownership and decision transition helpers.

use honk_ebpf_common::*;

/// Captured once at admission; `None` is reserved for stateless or model flows.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct UdpFlowOwner {
    pub token: u32,
    pub incarnation: Option<std::num::NonZeroU64>,
}

impl UdpFlowOwner {
    pub fn new(token: u32, incarnation: Option<u64>) -> anyhow::Result<Self> {
        let incarnation = incarnation
            .map(|incarnation| {
                anyhow::ensure!(
                    incarnation <= honk_ebpf_common::conn::FLOW_INCARNATION_MAX,
                    "UDP flow incarnation exceeds allocator domain"
                );
                std::num::NonZeroU64::new(incarnation)
                    .ok_or_else(|| anyhow::anyhow!("UDP flow incarnation must be nonzero"))
            })
            .transpose()?;
        Ok(Self { token, incarnation })
    }

    pub fn incarnation(self) -> Option<u64> {
        self.incarnation.map(std::num::NonZeroU64::get)
    }

    pub fn is_stateless(self, src_port: u16, dst_port: u16) -> bool {
        self.token == 0 && honk_ebpf_common::conn::is_stateless_udp_ports(src_port, dst_port)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpDecisionTransition {
    ArmDirect(u32),
    ActivateDirect(u32),
    ActivateProxy(u8, u32),
    Block,
}

#[derive(Debug, Clone, Copy)]
pub struct UdpDecisionCommit {
    pub key: TuplesKey,
    pub token: u32,
    pub transition: UdpDecisionTransition,
}

pub type UdpCommitApply<'a> = dyn FnMut() -> anyhow::Result<UdpDecisionCommitResult> + 'a;
pub type UdpCommitVisit<'a> = dyn FnMut(usize, &mut UdpCommitApply<'_>) -> anyhow::Result<()> + 'a;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpDecisionCommitResult {
    Applied,
    Missing,
    /// A newer kernel incarnation owns the tuple; nothing was removed.
    Superseded,
    TokenMismatch,
    StateMismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpDecisionSequenceStatus {
    pub next: u32,
    pub generation: u32,
}

impl UdpDecisionSequenceStatus {
    pub fn exhausted(self) -> bool {
        self.next >= honk_ebpf_common::UDP_DECISION_SEQUENCE_MASK
    }
}

pub fn validate_udp_decision_transition(transition: UdpDecisionTransition) -> anyhow::Result<()> {
    let mark = match transition {
        UdpDecisionTransition::ArmDirect(mark)
        | UdpDecisionTransition::ActivateDirect(mark)
        | UdpDecisionTransition::ActivateProxy(_, mark) => mark,
        UdpDecisionTransition::Block => return Ok(()),
    };
    anyhow::ensure!(
        !skb_mark_has_reserved_bits(mark),
        "UDP decision rule mark contains reserved skb bits: 0x{mark:08x}"
    );
    Ok(())
}

fn final_udp_meta(previous: RoutingMeta, outbound: u8, mark: u32, offload: bool) -> RoutingMeta {
    const DSCP_MASK: u64 = 0xff << 48;
    let preserved = unsafe { previous.raw } & (DSCP_MASK | ROUTING_META_FLAG_PUBLISHED);
    let flags = if offload {
        ROUTING_META_FLAG_OFFLOAD
    } else {
        0
    };
    RoutingMeta {
        raw: preserved | outbound as u64 | ((mark as u64) << 8) | flags,
    }
}

pub fn apply_udp_decision_transition(
    state: &mut ConnState,
    transition: UdpDecisionTransition,
) -> Result<(), UdpDecisionCommitResult> {
    let expected = match transition {
        UdpDecisionTransition::ActivateDirect(_) => UdpDecisionState::DirectArmed,
        UdpDecisionTransition::ArmDirect(_)
        | UdpDecisionTransition::ActivateProxy(_, _)
        | UdpDecisionTransition::Block => UdpDecisionState::Pending,
    };
    if state.state != expected as u8 {
        return Err(UdpDecisionCommitResult::StateMismatch);
    }
    if let UdpDecisionTransition::ActivateDirect(mark) = transition {
        let raw = unsafe { state.meta.raw };
        let armed_mark = ((raw >> 8) & 0xffff_ffff) as u32;
        if raw & 0xff != OutboundIndex::Direct as u64
            || armed_mark != mark
            || raw & ROUTING_META_FLAG_OFFLOAD != 0
        {
            return Err(UdpDecisionCommitResult::StateMismatch);
        }
    }
    match transition {
        UdpDecisionTransition::ArmDirect(mark) => {
            state.state = UdpDecisionState::DirectArmed as u8;
            state.meta = final_udp_meta(state.meta, OutboundIndex::Direct as u8, mark, false);
        }
        UdpDecisionTransition::ActivateDirect(mark) => {
            state.state = UdpDecisionState::None as u8;
            state.meta = final_udp_meta(state.meta, OutboundIndex::Direct as u8, mark, true);
        }
        UdpDecisionTransition::ActivateProxy(outbound, mark) => {
            state.state = UdpDecisionState::Proxy as u8;
            state.meta = final_udp_meta(state.meta, outbound, mark, false);
        }
        UdpDecisionTransition::Block => {
            state.state = UdpDecisionState::Block as u8;
            state.meta = final_udp_meta(state.meta, OutboundIndex::Block as u8, 0, false);
        }
    }
    Ok(())
}

pub fn udp_state_is_userspace_owned(state: u8) -> bool {
    state == UdpDecisionState::Preparing as u8
        || state == UdpDecisionState::Pending as u8
        || state == UdpDecisionState::Aborted as u8
        || state == UdpDecisionState::Proxy as u8
}

/// Unpublished UDP staging that `quiesce_udp_staging` and pending-only
/// retirement reclaim; Proxy and finished states belong to their endpoint.
pub fn udp_state_is_staged(state: u8) -> bool {
    state == UdpDecisionState::Preparing as u8
        || state == UdpDecisionState::Pending as u8
        || state == UdpDecisionState::Aborted as u8
}

pub fn udp_state_is_legacy_userspace_owned(state: &ConnState) -> bool {
    legacy_udp_userspace_outbound(state).is_some()
}

pub(super) fn legacy_udp_userspace_outbound(state: &ConnState) -> Option<u8> {
    if state.decision_token != 0 || state.state != UdpDecisionState::None as u8 {
        return None;
    }
    let raw = unsafe { state.meta.raw };
    if raw & ROUTING_META_FLAG_PUBLISHED == 0 || raw & ROUTING_META_FLAG_OFFLOAD != 0 {
        return None;
    }
    let outbound = (raw & 0xff) as u8;
    let must = ((raw >> 40) & 1) != 0;
    (outbound != OutboundIndex::Block as u8
        && (outbound != OutboundIndex::Direct as u8
            || !must
            || raw & ROUTING_META_FLAG_WAN_USERSPACE != 0))
        .then_some(outbound)
}
