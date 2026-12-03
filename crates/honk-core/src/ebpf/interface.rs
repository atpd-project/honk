//! Interface binding plan: one pure function from the configured LAN/WAN
//! entries and one rtnetlink topology snapshot to the set of TCX bindings the
//! datapath wants. No Aya, no I/O except [`read_topology`] and [`local_ip`].
//!
//! Relations (at most two levels; an entry nested deeper or in a loop is
//! refused as unsupported, the rest of the plan still binds):
//! - a member of a `bond`/`bridge` resolves to that master; a bond that is a
//!   bridge port resolves to the bridge;
//! - a member of any other master except `vrf`/`openvswitch` resolves to that
//!   master (one level); `vrf`/`openvswitch` members stay themselves;
//! - a LAN-intent bridge root also binds every port (a bond port stays one
//!   logical port); a bond root binds only itself, never its members.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::num::NonZeroU32;
use std::os::fd::OwnedFd;
#[cfg(test)]
use std::os::fd::{AsRawFd, RawFd};

use anyhow::Context as _;
use honk_config::config::{default_route_interface_from, is_auto_interface};

use crate::netlink::{
    DefaultRoute, FAM_V4, FIB_RULE_INVERT, FR_ACT_BLACKHOLE, FR_ACT_PROHIBIT, FR_ACT_TO_TBL,
    FR_ACT_UNREACHABLE, LinkSnapshot, NlSock, RuleSnapshot,
};

pub(crate) mod status;

const DUMP_ATTEMPTS: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Direction {
    Ingress,
    Egress,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TcProgram {
    LanIngressL2,
    LanIngressL3,
    LanEgressL2,
    LanEgressL3,
    WanIngressL2,
    WanIngressL3,
    WanEgressL2,
    WanEgressL3,
}

impl TcProgram {
    pub const ALL: [Self; 8] = [
        Self::LanIngressL2,
        Self::LanIngressL3,
        Self::LanEgressL2,
        Self::LanEgressL3,
        Self::WanIngressL2,
        Self::WanIngressL3,
        Self::WanEgressL2,
        Self::WanEgressL3,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::LanIngressL2 => "lan_ingress_l2",
            Self::LanIngressL3 => "lan_ingress_l3",
            Self::LanEgressL2 => "lan_egress_l2",
            Self::LanEgressL3 => "lan_egress_l3",
            Self::WanIngressL2 => "wan_ingress_l2",
            Self::WanIngressL3 => "wan_ingress_l3",
            Self::WanEgressL2 => "wan_egress_l2",
            Self::WanEgressL3 => "wan_egress_l3",
        }
    }

    /// Exposes the compiled-routing slots, so it needs the routing extension.
    pub fn routes(self) -> bool {
        matches!(
            self,
            Self::LanIngressL2 | Self::LanIngressL3 | Self::WanEgressL2 | Self::WanEgressL3
        )
    }

    fn select(lan: bool, direction: Direction, l2: bool) -> Self {
        match (lan, direction, l2) {
            (true, Direction::Ingress, true) => Self::LanIngressL2,
            (true, Direction::Ingress, false) => Self::LanIngressL3,
            (true, Direction::Egress, true) => Self::LanEgressL2,
            (true, Direction::Egress, false) => Self::LanEgressL3,
            (false, Direction::Ingress, true) => Self::WanIngressL2,
            (false, Direction::Ingress, false) => Self::WanIngressL3,
            (false, Direction::Egress, true) => Self::WanEgressL2,
            (false, Direction::Egress, false) => Self::WanEgressL3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Binding {
    pub ifindex: NonZeroU32,
    pub direction: Direction,
    pub program: TcProgram,
    /// Name of the bound link itself (a bridge port, not its root).
    pub interface: String,
}

impl Binding {
    pub(crate) fn key(&self) -> (NonZeroU32, Direction) {
        (self.ifindex, self.direction)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnboundReason {
    Absent,
    AutoUnresolved,
    /// Present but never bindable; fixed by changing the configuration.
    Refused(RefusedReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RefusedReason {
    /// The canonical root has no framing the programs can parse.
    UnsupportedType {
        arphrd: u16,
    },
    UnsupportedNesting,
    /// A `vrf` device: members see the traffic, never the VRF itself.
    VrfRoot,
    /// `dae0` / `dae0peer`.
    OwnedLink,
}

impl std::fmt::Display for RefusedReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedType { arphrd } => write!(f, "unsupported link type {arphrd}"),
            Self::UnsupportedNesting => {
                f.write_str("unsupported bond/bridge nesting or self-master")
            }
            Self::VrfRoot => f.write_str("a vrf device (configure a member instead)"),
            Self::OwnedLink => f.write_str("a link honk owns"),
        }
    }
}

/// Which TC program family fits a link; decided from `(ifi_type, ifi_flags)`
/// alone, so a bond or team master follows its current first port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Framing {
    /// Ethernet header at the TC hook.
    L2,
    /// No link header declared; the programs still parse an Ethernet header
    /// the kernel reports in front of the network header.
    L3,
    Unsupported,
}

const ARPHRD_RAWIP: u16 = 519;
const ARPHRD_IP6GRE: u16 = 823;

impl Framing {
    pub(crate) fn of(arphrd: u16, flags: u32) -> Self {
        match arphrd {
            libc::ARPHRD_ETHER => Self::L2,
            libc::ARPHRD_NONE
            | libc::ARPHRD_PPP
            | ARPHRD_RAWIP
            | libc::ARPHRD_TUNNEL
            | libc::ARPHRD_TUNNEL6
            | libc::ARPHRD_SIT => Self::L3,
            // Flags conservatively classify GRE; ip6gre changelink can leave
            // header_ops inconsistent with them and is unsupported.
            libc::ARPHRD_IPGRE | ARPHRD_IP6GRE
                if flags & libc::IFF_POINTOPOINT as u32 != 0
                    && flags & libc::IFF_BROADCAST as u32 == 0 =>
            {
                Self::L3
            }
            _ => Self::Unsupported,
        }
    }
}

fn refusal(root: &LinkSnapshot) -> Option<RefusedReason> {
    if root.kind.as_deref() == Some("vrf") {
        Some(RefusedReason::VrfRoot)
    } else if Framing::of(root.arphrd, root.flags) == Framing::Unsupported {
        Some(RefusedReason::UnsupportedType {
            arphrd: root.arphrd,
        })
    } else {
        None
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Topology {
    pub links: Vec<LinkSnapshot>,
    /// Interface of the IPv4 default route ([`default_route_interface`]); only
    /// read (and only meaningful) when some configured entry is `auto`.
    pub default_route: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InterfacePlan {
    /// Unique `(ifindex, direction)`, sorted by that key.
    pub bindings: Vec<Binding>,
    /// Configured entries as written that are not bound this round.
    pub unbound: Vec<(String, UnboundReason)>,
    /// Resolved configured names (absent ones included), config order,
    /// `auto` resolved, deduplicated. Unresolved `auto` is omitted.
    pub lan: Vec<String>,
    pub wan: Vec<String>,
    /// Canonical roots of the existing LAN names (self-protection, local_ip).
    pub lan_roots: Vec<String>,
    /// Canonical roots with WAN intent, `LanWan` included (accept_ra targets).
    pub wan_roots: Vec<(NonZeroU32, String)>,
    /// Configured entries as written that resolve to a bindable root, with every
    /// ifindex their bindings derive from (root and bridge ports).
    /// Unresolved `auto`, absent and refused entries are in `unbound` instead.
    pub bound: Vec<(String, Vec<NonZeroU32>)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum TcAttachMode {
    #[default]
    Tcx,
    Clsact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ClsactBinding {
    pub ifindex: NonZeroU32,
    pub direction: Direction,
    pub handle: u32,
    pub priority: u16,
}

/// Non-owning handle stored inside [`BindingSnapshot`] / `InterfaceBindings`.
/// Cloning into a snapshot duplicates a TCX FD or copies `clsact` identifiers
/// without detaching the live filter when the snapshot drops.
#[derive(Debug)]
pub(crate) enum OwnedLink {
    Tcx(OwnedFd),
    Clsact(ClsactBinding),
}

impl OwnedLink {
    pub(crate) fn try_clone(&self) -> io::Result<Self> {
        match self {
            Self::Tcx(fd) => fd.try_clone().map(Self::Tcx),
            Self::Clsact(cls) => Ok(Self::Clsact(*cls)),
        }
    }

    #[cfg(test)]
    pub(crate) fn tcx_raw_fd(&self) -> Option<RawFd> {
        match self {
            Self::Tcx(fd) => Some(fd.as_raw_fd()),
            Self::Clsact(_) => None,
        }
    }

    pub(crate) fn into_retired(self) -> RetiredLink {
        RetiredLink(self)
    }
}

/// Removed or replaced binding returned from [`BindingCommit::apply_to`].
/// Dropping a retired link closes TCX FDs or deletes the owned `clsact` filter.
#[derive(Debug)]
pub struct RetiredLink(OwnedLink);

impl RetiredLink {
    #[cfg(test)]
    pub(crate) fn tcx_raw_fd(&self) -> Option<RawFd> {
        self.0.tcx_raw_fd()
    }
}

impl Drop for RetiredLink {
    fn drop(&mut self) {
        if let OwnedLink::Clsact(cls) = self.0
            && let Err(error) = crate::netlink::tc_del_owned_bpf(
                cls.ifindex.get(),
                cls.direction == Direction::Ingress,
                cls.priority,
                cls.handle,
            )
        {
            tracing::warn!(
                ifindex = cls.ifindex.get(),
                handle = cls.handle,
                %error,
                "failed to delete owned clsact filter"
            );
        }
    }
}

/// What the owner holds; moved into the apply step.
#[derive(Debug, Default)]
pub struct BindingSnapshot {
    pub(crate) mode: TcAttachMode,
    pub(crate) programs: Vec<(TcProgram, OwnedFd)>,
    /// `(binding, link or filter id, held link)`.
    pub(crate) owned: Vec<(Binding, u32, OwnedLink)>,
}

#[derive(Debug, Default)]
pub struct BindingCommit {
    pub(crate) add: Vec<(Binding, u32, OwnedLink)>,
    pub(crate) remove: Vec<(NonZeroU32, Direction)>,
    pub(crate) reprogram: Vec<(NonZeroU32, Direction, TcProgram)>,
    /// Retained keys whose link now has another name (same ifindex).
    pub(crate) rename: Vec<(NonZeroU32, Direction, String)>,
}

impl BindingCommit {
    pub(crate) fn is_empty(&self) -> bool {
        self.add.is_empty()
            && self.remove.is_empty()
            && self.reprogram.is_empty()
            && self.rename.is_empty()
    }

    pub(crate) fn keys_after(
        &self,
        held: &[(NonZeroU32, Direction)],
    ) -> Vec<(NonZeroU32, Direction)> {
        let mut owned: Vec<_> = held
            .iter()
            .copied()
            .filter(|key| !self.remove.contains(key))
            .collect();
        for (binding, ..) in &self.add {
            let key = binding.key();
            if !owned.contains(&key) {
                owned.push(key);
            }
        }
        owned
    }

    /// Apply to an owner's `(binding, link id, link)` table: removals, then
    /// reprograms and renames, then adds. An add for an existing
    /// `(ifindex, direction)` replaces it; a removal, reprogram or rename of a
    /// missing key is ignored. Returns the replaced or removed links for
    /// off-lock teardown.
    pub(crate) fn apply_to(self, owned: &mut Vec<(Binding, u32, OwnedLink)>) -> Vec<RetiredLink> {
        let mut closed = Vec::new();
        for gone in self.remove {
            if let Some(at) = owned.iter().position(|(b, ..)| b.key() == gone) {
                closed.push(owned.swap_remove(at).2.into_retired());
            }
        }
        for (ifindex, direction, program) in self.reprogram {
            if let Some((b, ..)) = owned
                .iter_mut()
                .find(|(b, ..)| b.key() == (ifindex, direction))
            {
                b.program = program;
            }
        }
        for (ifindex, direction, interface) in self.rename {
            if let Some((b, ..)) = owned
                .iter_mut()
                .find(|(b, ..)| b.key() == (ifindex, direction))
            {
                b.interface = interface;
            }
        }
        for added in self.add {
            if let Some(at) = owned.iter().position(|(b, ..)| b.key() == added.0.key()) {
                closed.push(std::mem::replace(&mut owned[at], added).2.into_retired());
            } else {
                owned.push(added);
            }
        }
        closed
    }
}

#[derive(Debug, Default)]
pub(crate) struct ApplyReport {
    pub commit: BindingCommit,
    pub failed: Vec<(Binding, anyhow::Error)>,
    pub topology_changed: bool,
}

/// Blocking: rtnetlink link dump, retried up to three times when it races a
/// table change.
pub(crate) fn dump_links() -> io::Result<Vec<LinkSnapshot>> {
    retry_interrupted(|| NlSock::new()?.dump_links())
}

/// Blocking: rtnetlink link dump (up to three attempts when it races a table
/// change) and, only when `need_default_route`, the route table. A failed
/// route read is an error, never "no default route". Both views are the
/// calling thread's network namespace (`/proc/net` would be the process's).
pub(crate) fn read_topology(need_default_route: bool) -> anyhow::Result<Topology> {
    let links = dump_links().context("dump links")?;
    let default_route = if need_default_route {
        default_route_interface(&links)?
    } else {
        None
    };
    Ok(Topology {
        links,
        default_route,
    })
}

/// The TC variants verified at startup: what `plan` binds now. Routing
/// publication verifies its extension against a loaded routing target, so one
/// is added when the plan binds none. Any other variant is loaded when a later
/// plan first needs it.
pub(crate) fn initial_programs(plan: &InterfacePlan, lan_configured: bool) -> Vec<TcProgram> {
    let mut programs: Vec<TcProgram> = TcProgram::ALL
        .into_iter()
        .filter(|program| plan.bindings.iter().any(|b| b.program == *program))
        .collect();
    if !programs.iter().any(|program| program.routes()) {
        programs.push(if lan_configured {
            TcProgram::LanIngressL2
        } else {
            TcProgram::WanEgressL2
        });
    }
    programs
}

pub(crate) fn any_auto(lan: &[String], wan: &[String]) -> bool {
    lan.iter().chain(wan).any(|name| is_auto_interface(name))
}

pub(crate) fn read_and_plan(
    lan: &[String],
    wan: &[String],
) -> anyhow::Result<(Topology, InterfacePlan)> {
    let topology = read_topology(any_auto(lan, wan))?;
    let plan = plan(lan, wan, &topology);
    Ok((topology, plan))
}

fn retry_interrupted<T>(mut op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let mut attempt = 1;
    loop {
        match op() {
            Err(error) if error.kind() == io::ErrorKind::Interrupted && attempt < DUMP_ATTEMPTS => {
                attempt += 1;
            }
            result => return result,
        }
    }
}

fn default_route(read: io::Result<String>) -> anyhow::Result<Option<String>> {
    let text = read.context("read /proc/net/route")?;
    Ok(default_route_interface_from(&text))
}

/// Blocking: the interface `auto` resolves to. The main table's lowest-metric
/// IPv4 default wins; without one (Android netd keeps defaults in per-network
/// tables), [`policy_default_route`] over one rule and route dump.
pub(crate) fn default_route_interface(links: &[LinkSnapshot]) -> anyhow::Result<Option<String>> {
    if let Some(name) = default_route(std::fs::read_to_string("/proc/thread-self/net/route"))? {
        return Ok(Some(name));
    }
    let (rules, routes) = retry_interrupted(|| {
        let mut nl = NlSock::new()?;
        let rules = match nl.dump_rules(FAM_V4) {
            // A kernel without policy routing (CONFIG_FIB_RULES/IP_MULTIPLE_TABLES) has no rules.
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EOPNOTSUPP | libc::EAFNOSUPPORT)
                ) =>
            {
                Vec::new()
            }
            rules => rules?,
        };
        Ok((rules, nl.dump_default_routes(FAM_V4)?))
    })
    .context("dump IPv4 rules and default routes")?;
    Ok(policy_default_route(&rules, &routes, links))
}

/// Interfaces `auto` never resolves to through policy tables: honk's own
/// links, loopback/dummy placeholders and VPN tunnels, whose tables are walked
/// past to the underlying network. shortcut: a name heuristic (Android's clat
/// `v4-rmnet*` is a tun and must stay eligible); extend when a tunnel slips by.
fn excluded_from_auto(link: &LinkSnapshot) -> bool {
    const PREFIXES: &[&str] = &["dummy", "tun", "ipsec", "wg", "warp", "tailscale"];
    matches!(link.name.as_str(), "lo" | "dae0" | "dae0peer")
        || PREFIXES.iter().any(|prefix| link.name.starts_with(prefix))
        || matches!(link.kind.as_deref(), Some("dummy" | "wireguard"))
        || link.flags & libc::IFF_LOOPBACK as u32 != 0
}

fn usable_for_auto(link: &LinkSnapshot) -> bool {
    let running = (libc::IFF_UP | libc::IFF_LOWER_UP) as u32;
    link.flags & running == running && !excluded_from_auto(link)
}

/// Whether `rule` selects an unmarked, uid-0 packet originated on this host.
fn rule_matches_local_unmarked(rule: &RuleSnapshot) -> bool {
    rule.flags & FIB_RULE_INVERT == 0
        && rule.src_len == 0
        && rule.dst_len == 0
        && rule.tos == 0
        && rule.oifname.is_none()
        && !rule.other_selector
        && rule.iifname.as_deref().is_none_or(|name| name == "lo")
        && rule.fwmark & rule.fwmask == 0
        && rule.uid_range.is_none_or(|(start, _)| start == 0)
}

/// The IPv4 default route an unmarked, uid-0, locally originated packet takes
/// through the policy rules, skipping tables whose default leaves through an
/// excluded or not running link. Following the rules rather than the lowest
/// metric across tables picks the active network when several keep a
/// default (netd moves its default-network rule on Wi-Fi/cellular switches).
/// A matched unreachable/prohibit/blackhole rule or default ends the walk with
/// None, as the kernel would; `throw` and `goto`/`nop` rules are passed over.
/// shortcut: a multipath default (no `RTA_OIF`) is skipped although the kernel
/// would use it; resolve its first hop if a policy-routed host needs one.
pub(crate) fn policy_default_route(
    rules: &[RuleSnapshot],
    routes: &[DefaultRoute],
    links: &[LinkSnapshot],
) -> Option<String> {
    let by_index: HashMap<u32, &LinkSnapshot> = links
        .iter()
        .map(|link| (link.ifindex.get(), link))
        .collect();
    let mut rules: Vec<&RuleSnapshot> = rules.iter().collect();
    rules.sort_by_key(|rule| rule.priority);
    for rule in rules
        .into_iter()
        .filter(|rule| rule_matches_local_unmarked(rule))
    {
        match rule.action {
            FR_ACT_TO_TBL => {}
            FR_ACT_UNREACHABLE | FR_ACT_PROHIBIT | FR_ACT_BLACKHOLE => return None,
            _ => continue,
        }
        if rule.suppress_prefixlen.is_some() {
            continue;
        }
        let mut defaults: Vec<&DefaultRoute> = routes
            .iter()
            .filter(|route| route.table == rule.table)
            .collect();
        defaults.sort_by_key(|route| (route.metric, route.oif));
        for route in defaults {
            match route.kind {
                libc::RTN_UNICAST => {
                    if let Some(link) = route.oif.and_then(|oif| by_index.get(&oif))
                        && usable_for_auto(link)
                    {
                        return Some(link.name.clone());
                    }
                }
                libc::RTN_UNREACHABLE | libc::RTN_PROHIBIT | libc::RTN_BLACKHOLE => return None,
                libc::RTN_THROW => break,
                _ => {}
            }
        }
    }
    None
}

struct Index<'a> {
    by_name: HashMap<&'a str, &'a LinkSnapshot>,
    by_index: HashMap<NonZeroU32, &'a LinkSnapshot>,
}

impl<'a> Index<'a> {
    fn new(links: &'a [LinkSnapshot]) -> Self {
        Self {
            by_name: links
                .iter()
                .map(|link| (link.name.as_str(), link))
                .collect(),
            by_index: links.iter().map(|link| (link.ifindex, link)).collect(),
        }
    }

    fn master(&self, link: &LinkSnapshot) -> Option<&'a LinkSnapshot> {
        self.by_index.get(&link.master?).copied()
    }
}

fn is_bond_or_bridge(link: &LinkSnapshot) -> bool {
    matches!(link.kind.as_deref(), Some("bond" | "bridge"))
}

fn canonical_root<'a>(
    index: &Index<'a>,
    link: &'a LinkSnapshot,
) -> Result<&'a LinkSnapshot, RefusedReason> {
    let Some(master) = index.master(link) else {
        return Ok(link);
    };
    if master.ifindex == link.ifindex {
        return Err(RefusedReason::UnsupportedNesting);
    }
    match master.kind.as_deref() {
        Some("vrf" | "openvswitch") => Ok(link),
        Some(kind @ ("bond" | "bridge")) => {
            let Some(upper) = index.master(master) else {
                return Ok(master);
            };
            match (kind, upper.kind.as_deref()) {
                ("bond", Some("bridge")) => {
                    if index.master(upper).is_some_and(is_bond_or_bridge) {
                        return Err(RefusedReason::UnsupportedNesting);
                    }
                    Ok(upper)
                }
                (_, Some("bond" | "bridge")) => Err(RefusedReason::UnsupportedNesting),
                _ => Ok(master),
            }
        }
        _ => Ok(master),
    }
}

struct Root<'a> {
    link: &'a LinkSnapshot,
    lan: bool,
    wan: bool,
    /// Root plus the bridge ports its intent binds.
    derived: Vec<NonZeroU32>,
}

/// Resolve entries to names in config order: `auto` through the default route,
/// deduplicated by name. Unresolved `auto` goes to `unbound`.
fn resolve(
    entries: &[String],
    default_route: Option<&str>,
    unbound: &mut Vec<(String, UnboundReason)>,
) -> Vec<(String, String)> {
    let mut resolved: Vec<(String, String)> = Vec::with_capacity(entries.len());
    for entry in entries {
        let name = if is_auto_interface(entry) {
            match default_route {
                Some(name) => name,
                None => {
                    note_unbound(unbound, entry, UnboundReason::AutoUnresolved);
                    continue;
                }
            }
        } else {
            entry.as_str()
        };
        if !resolved.iter().any(|(existing, _)| existing == name) {
            resolved.push((name.to_string(), entry.clone()));
        }
    }
    resolved
}

fn note_unbound(unbound: &mut Vec<(String, UnboundReason)>, entry: &str, reason: UnboundReason) {
    if !unbound.iter().any(|(e, r)| e == entry && *r == reason) {
        unbound.push((entry.to_string(), reason));
    }
}

/// Mark the root of every bindable name with `lan`/`wan` intent; refused and
/// absent names are reported in `unbound` and mark nothing.
fn mark_roots<'a>(
    index: &Index<'a>,
    names: &[(String, String)],
    lan: bool,
    roots: &mut Vec<Root<'a>>,
    unbound: &mut Vec<(String, UnboundReason)>,
) -> Vec<Option<NonZeroU32>> {
    let mut ids = Vec::with_capacity(names.len());
    for (name, entry) in names {
        // honk's own links are refused by configured name (`dae0peer` is in daens).
        let root = match (name.as_str(), index.by_name.get(name.as_str())) {
            ("dae0" | "dae0peer", _) => Err(UnboundReason::Refused(RefusedReason::OwnedLink)),
            (_, None) => Err(UnboundReason::Absent),
            (_, Some(link)) => canonical_root(index, link).map_err(UnboundReason::Refused),
        };
        let root = match root {
            Ok(root) => root,
            Err(reason) => {
                note_unbound(unbound, entry, reason);
                ids.push(None);
                continue;
            }
        };
        if let Some(reason) = refusal(root) {
            note_unbound(unbound, entry, UnboundReason::Refused(reason));
            ids.push(None);
            continue;
        }
        let slot = match roots.iter().position(|r| r.link.ifindex == root.ifindex) {
            Some(slot) => slot,
            None => {
                roots.push(Root {
                    link: root,
                    lan: false,
                    wan: false,
                    derived: vec![root.ifindex],
                });
                roots.len() - 1
            }
        };
        if lan {
            roots[slot].lan = true;
        } else {
            roots[slot].wan = true;
        }
        ids.push(Some(root.ifindex));
    }
    ids
}

fn bind(
    bindings: &mut BTreeMap<(NonZeroU32, Direction), Binding>,
    link: &LinkSnapshot,
    direction: Direction,
    lan: bool,
) {
    // A bridge port the programs cannot parse is skipped.
    let l2 = match Framing::of(link.arphrd, link.flags) {
        Framing::L2 => true,
        Framing::L3 => false,
        Framing::Unsupported => return,
    };
    let program = TcProgram::select(lan, direction, l2);
    bindings
        .entry((link.ifindex, direction))
        .or_insert_with(|| Binding {
            ifindex: link.ifindex,
            direction,
            program,
            interface: link.name.clone(),
        });
}

fn dedup_roots(ids: &[Option<NonZeroU32>]) -> Vec<NonZeroU32> {
    let mut out: Vec<NonZeroU32> = Vec::new();
    for id in ids.iter().flatten() {
        if !out.contains(id) {
            out.push(*id);
        }
    }
    out
}

pub(crate) fn plan(lan: &[String], wan: &[String], topology: &Topology) -> InterfacePlan {
    let index = Index::new(&topology.links);
    let mut unbound = Vec::new();
    let lan_names = resolve(lan, topology.default_route.as_deref(), &mut unbound);
    let wan_names = resolve(wan, topology.default_route.as_deref(), &mut unbound);

    let mut roots: Vec<Root> = Vec::new();
    let lan_ids = mark_roots(&index, &lan_names, true, &mut roots, &mut unbound);
    let wan_ids = mark_roots(&index, &wan_names, false, &mut roots, &mut unbound);

    // Roots first: a root's own role binding wins over any expansion.
    let mut bindings = BTreeMap::new();
    for root in &roots {
        // Lan: lan/lan. Wan: wan/wan. LanWan: LAN ingress, WAN egress.
        bind(&mut bindings, root.link, Direction::Ingress, root.lan);
        bind(
            &mut bindings,
            root.link,
            Direction::Egress,
            root.lan && !root.wan,
        );
    }
    for root in &mut roots {
        if root.link.kind.as_deref() == Some("bridge") && root.lan {
            for port in topology
                .links
                .iter()
                .filter(|l| l.master == Some(root.link.ifindex))
            {
                bind(&mut bindings, port, Direction::Ingress, true);
                bind(&mut bindings, port, Direction::Egress, true);
                root.derived.push(port.ifindex);
            }
        }
    }

    let mut bound: Vec<(String, Vec<NonZeroU32>)> = Vec::new();
    for (names, ids) in [(&lan_names, &lan_ids), (&wan_names, &wan_ids)] {
        for ((_, entry), id) in names.iter().zip(ids) {
            let Some(id) = id else { continue };
            if !bound.iter().any(|(existing, _)| existing == entry)
                && let Some(root) = roots.iter().find(|r| r.link.ifindex == *id)
            {
                bound.push((entry.clone(), root.derived.clone()));
            }
        }
    }
    let lan_list: Vec<String> = lan_names.into_iter().map(|(name, _)| name).collect();
    let wan_list: Vec<String> = wan_names.into_iter().map(|(name, _)| name).collect();

    let root_named = |id: NonZeroU32| index.by_index[&id].name.clone();
    let lan_roots = dedup_roots(&lan_ids).into_iter().map(root_named).collect();
    let wan_roots = dedup_roots(&wan_ids)
        .into_iter()
        .map(|id| (id, root_named(id)))
        .collect();

    InterfacePlan {
        bindings: bindings.into_values().collect(),
        unbound,
        lan: lan_list,
        wan: wan_list,
        lan_roots,
        wan_roots,
        bound,
    }
}

/// The canonical root the binding uses: first LAN root, else first WAN root
/// (absent names never reach either list).
pub(crate) fn local_ip_interface(plan: &InterfacePlan) -> Option<&str> {
    plan.lan_roots
        .first()
        .or_else(|| plan.wan_roots.first().map(|(_, name)| name))
        .map(String::as_str)
}

/// First IPv4 of [`local_ip_interface`] as `u32::from_ne_bytes(octets)`; 0 if none.
pub(crate) fn local_ip(plan: &InterfacePlan) -> u32 {
    let Some(name) = local_ip_interface(plan) else {
        return 0;
    };
    nix::ifaddrs::getifaddrs()
        .ok()
        .and_then(|mut addrs| {
            addrs.find_map(|ifa| {
                if ifa.interface_name != name {
                    return None;
                }
                ifa.address?
                    .as_sockaddr_in()
                    .map(|sock| u32::from_ne_bytes(sock.ip().octets()))
            })
        })
        .unwrap_or(0)
}

#[cfg(test)]
mod tests;
