use super::*;
use crate::ebpf::test_support::{LinkExt, link, planned};

const NONE: u16 = 0xfffe;
const PPP: u16 = 512;

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
}

fn base() -> Vec<LinkSnapshot> {
    vec![link(1, "lo").arphrd(772), link(2, "ens3"), link(3, "eth1")]
}

/// br0 (10) with ports p1 (11) and p2 (12).
fn bridge() -> Vec<LinkSnapshot> {
    vec![
        link(10, "br0").kind("bridge"),
        link(11, "p1").master(10),
        link(12, "p2").master(10),
    ]
}

/// bond0 (20) with members m1 (21) and m2 (22).
fn bond() -> Vec<LinkSnapshot> {
    vec![
        link(20, "bond0").kind("bond"),
        link(21, "m1").master(20),
        link(22, "m2").master(20),
    ]
}

/// br0 (10) with port p1 (11) and port bond0 (20, members m1 21, m2 22).
fn bond_in_bridge() -> Vec<LinkSnapshot> {
    vec![
        link(10, "br0").kind("bridge"),
        link(11, "p1").master(10),
        link(20, "bond0").kind("bond").master(10),
        link(21, "m1").master(20),
        link(22, "m2").master(20),
    ]
}

fn topology(groups: &[Vec<LinkSnapshot>]) -> Topology {
    Topology {
        links: groups.iter().flatten().cloned().collect(),
        default_route: None,
    }
}

fn run(lan: &[&str], wan: &[&str], groups: &[Vec<LinkSnapshot>]) -> InterfacePlan {
    planned(lan, wan, &topology(groups))
}

/// `"<ifindex> in|eg <program>"`, in plan order.
fn set(plan: &InterfacePlan) -> Vec<String> {
    plan.bindings
        .iter()
        .map(|binding| {
            let direction = match binding.direction {
                Direction::Ingress => "in",
                Direction::Egress => "eg",
            };
            format!("{} {direction} {}", binding.ifindex, binding.program.name())
        })
        .collect()
}

/// Every ifindex the entry (as written) derives its bindings from, sorted.
fn bound(plan: &InterfacePlan, entry: &str) -> Vec<NonZeroU32> {
    let (_, derived) = plan
        .bound
        .iter()
        .find(|(name, _)| name == entry)
        .unwrap_or_else(|| panic!("{entry} is not a bound entry in {:?}", plan.bound));
    let mut derived = derived.clone();
    derived.sort_unstable();
    derived
}

fn ids(values: &[u32]) -> Vec<NonZeroU32> {
    values
        .iter()
        .map(|v| NonZeroU32::new(*v).unwrap())
        .collect()
}

#[test]
fn program_names_are_unique_and_cover_all_variants() {
    let mut names: Vec<_> = TcProgram::ALL
        .iter()
        .map(|program| program.name())
        .collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), 8);
}

#[test]
fn startup_verifies_only_what_the_plan_binds_plus_one_routing_target() {
    use TcProgram::*;
    let ethernet_wan = run(&[], &["ens3"], &[base()]);
    assert_eq!(
        initial_programs(&ethernet_wan, false),
        [WanIngressL2, WanEgressL2]
    );
    let ppp_wan = run(&[], &["ppp0"], &[vec![link(51, "ppp0").arphrd(PPP)]]);
    assert_eq!(
        initial_programs(&ppp_wan, false),
        [WanIngressL3, WanEgressL3]
    );
    let lan = run(&["ens3"], &[], &[base()]);
    assert_eq!(initial_programs(&lan, true), [LanIngressL2, LanEgressL2]);
    let absent = run(&["br9"], &["wan9"], &[base()]);
    assert!(absent.bindings.is_empty());
    assert_eq!(initial_programs(&absent, true), [LanIngressL2]);
    assert_eq!(initial_programs(&absent, false), [WanEgressL2]);
}

#[test]
fn single_lan() {
    let plan = run(&["ens3"], &[], &[base()]);
    assert_eq!(set(&plan), ["2 in lan_ingress_l2", "2 eg lan_egress_l2"]);
    assert_eq!(plan.lan, ["ens3"]);
    assert!(plan.wan.is_empty() && plan.wan_roots.is_empty() && plan.unbound.is_empty());
    assert_eq!(plan.lan_roots, ["ens3"]);
    assert_eq!(bound(&plan, "ens3"), ids(&[2]));
    assert_eq!(plan.bindings[0].interface, "ens3");
}

#[test]
fn wan_only_synthesizes_no_lan_or_loopback() {
    let plan = run(&[], &["ens3"], &[base()]);
    assert_eq!(set(&plan), ["2 in wan_ingress_l2", "2 eg wan_egress_l2"]);
    assert!(plan.lan_roots.is_empty());
    assert_eq!(
        plan.wan_roots,
        [(NonZeroU32::new(2).unwrap(), "ens3".to_string())]
    );
    assert_eq!(bound(&plan, "ens3"), ids(&[2]));
}

#[test]
fn fully_shared_interface_is_lan_wan() {
    let plan = run(&["ens3"], &["ens3"], &[base()]);
    assert_eq!(set(&plan), ["2 in lan_ingress_l2", "2 eg wan_egress_l2"]);
    assert_eq!(plan.lan_roots, ["ens3"]);
    assert_eq!(
        plan.wan_roots,
        [(NonZeroU32::new(2).unwrap(), "ens3".to_string())]
    );
    assert_eq!(bound(&plan, "ens3"), ids(&[2]));
}

#[test]
fn shared_second_lan_is_lan_wan_and_the_first_stays_lan() {
    // A name in both lists is one entry that binds once.
    let plan = run(&["ens3", "eth1"], &["eth1"], &[base()]);
    assert_eq!(plan.lan_roots, ["ens3", "eth1"]);
    assert_eq!(bound(&plan, "eth1"), ids(&[3]));
    assert_eq!(
        set(&plan),
        [
            "2 in lan_ingress_l2",
            "2 eg lan_egress_l2",
            "3 in lan_ingress_l2",
            "3 eg wan_egress_l2",
        ]
    );
}

#[test]
fn config_order_and_duplicates_do_not_change_bindings() {
    let expected = run(&["ens3", "eth1"], &["ens3"], &[base()]).bindings;
    for (lan, wan) in [
        (&["eth1", "ens3"][..], &["ens3"][..]),
        (&["ens3", "eth1", "ens3"], &["ens3", "ens3"]),
        (&["eth1", "ens3", "eth1"], &["ens3"]),
    ] {
        assert_eq!(
            run(lan, wan, &[base()]).bindings,
            expected,
            "{lan:?} {wan:?}"
        );
    }
    let plan = run(&["ens3", "eth1", "ens3"], &["ens3", "ens3"], &[base()]);
    assert_eq!(plan.lan, ["ens3", "eth1"]);
    assert_eq!(plan.wan, ["ens3"]);
}

#[test]
fn bridge_root_and_port_alias_cover_the_same_links() {
    let expected = [
        "10 in lan_ingress_l2",
        "10 eg lan_egress_l2",
        "11 in lan_ingress_l2",
        "11 eg lan_egress_l2",
        "12 in lan_ingress_l2",
        "12 eg lan_egress_l2",
    ];
    for lan in [&["br0"][..], &["p1"], &["p2", "br0"], &["p1", "p2"]] {
        let plan = run(lan, &[], &[base(), bridge()]);
        assert_eq!(set(&plan), expected, "{lan:?}");
        assert_eq!(plan.lan_roots, ["br0"], "{lan:?}");
        assert_eq!(bound(&plan, lan[0]), ids(&[10, 11, 12]), "{lan:?}");
    }
}

#[test]
fn wan_bridge_root_binds_only_itself() {
    let plan = run(&[], &["br0"], &[bridge()]);
    assert_eq!(set(&plan), ["10 in wan_ingress_l2", "10 eg wan_egress_l2"]);
    assert_eq!(bound(&plan, "br0"), ids(&[10]));
}

#[test]
fn bond_root_binds_only_itself_whatever_alias_names_it() {
    let lan_expected = ["20 in lan_ingress_l2", "20 eg lan_egress_l2"];
    for lan in [&["bond0"][..], &["m1"], &["m1", "bond0", "m2"]] {
        let plan = run(lan, &[], &[bond()]);
        assert_eq!(set(&plan), lan_expected, "{lan:?}");
        assert_eq!(plan.lan_roots, ["bond0"], "{lan:?}");
        assert_eq!(bound(&plan, lan[0]), ids(&[20]), "{lan:?}");
    }
    let wan_expected = ["20 in wan_ingress_l2", "20 eg wan_egress_l2"];
    for wan in [&["bond0"][..], &["m2", "bond0"]] {
        let plan = run(&[], wan, &[bond()]);
        assert_eq!(set(&plan), wan_expected, "{wan:?}");
        assert_eq!(
            plan.wan_roots,
            [(NonZeroU32::new(20).unwrap(), "bond0".to_string())]
        );
    }
    // Shared LAN/WAN through a member name and the master: one LanWan root.
    let plan = run(&["m1"], &["bond0"], &[bond()]);
    assert_eq!(set(&plan), ["20 in lan_ingress_l2", "20 eg wan_egress_l2"]);
}

#[test]
fn lan_bridge_with_wan_bond_port_upgrades_only_the_bridge() {
    let expected = [
        "10 in lan_ingress_l2",
        "10 eg wan_egress_l2",
        "11 in lan_ingress_l2",
        "11 eg lan_egress_l2",
        "20 in lan_ingress_l2",
        "20 eg lan_egress_l2",
    ];
    // WAN names the bond port or one of its physical members: same plan, no members bound.
    for wan in ["bond0", "m1", "br0"] {
        let plan = run(&["br0"], &[wan], &[bond_in_bridge()]);
        assert_eq!(set(&plan), expected, "{wan}");
        assert_eq!(plan.lan_roots, ["br0"]);
        assert_eq!(
            plan.wan_roots,
            [(NonZeroU32::new(10).unwrap(), "br0".to_string())]
        );
    }
    let plan = run(&["br0"], &["bond0"], &[bond_in_bridge()]);
    assert_eq!(bound(&plan, "br0"), ids(&[10, 11, 20]));
    assert_eq!(bound(&plan, "bond0"), ids(&[10, 11, 20]));
}

#[test]
fn bond_in_bridge_member_and_port_alias_resolve_to_the_bridge() {
    let reference = run(&["br0"], &[], &[bond_in_bridge()]).bindings;
    for lan in ["bond0", "m1", "m2", "p1"] {
        assert_eq!(
            run(&[lan], &[], &[bond_in_bridge()]).bindings,
            reference,
            "{lan}"
        );
    }
}

#[test]
fn explicit_vlan_keeps_its_own_boundary() {
    let links = vec![link(4, "eth0"), link(5, "eth0.100").kind("vlan")];
    let plan = run(&["eth0.100"], &[], &[links]);
    assert_eq!(set(&plan), ["5 in lan_ingress_l2", "5 eg lan_egress_l2"]);
    assert_eq!(plan.lan_roots, ["eth0.100"]);
}

#[test]
fn vrf_member_is_not_promoted() {
    let links = vec![link(30, "vrf0").kind("vrf"), link(31, "eth2").master(30)];
    let plan = run(&["eth2"], &[], &[links]);
    assert_eq!(set(&plan), ["31 in lan_ingress_l2", "31 eg lan_egress_l2"]);
    assert_eq!(plan.lan_roots, ["eth2"]);

    let links = vec![
        link(32, "ovs-system").kind("openvswitch"),
        link(33, "eth3").master(32),
    ];
    let plan = run(&[], &["eth3"], &[links]);
    assert_eq!(set(&plan), ["33 in wan_ingress_l2", "33 eg wan_egress_l2"]);
}

#[test]
fn team_member_is_promoted_without_member_expansion() {
    let links = vec![
        link(40, "team0").kind("team"),
        link(41, "eth3").master(40),
        link(42, "eth4").master(40),
    ];
    let plan = run(&["eth3"], &[], &[links]);
    assert_eq!(set(&plan), ["40 in lan_ingress_l2", "40 eg lan_egress_l2"]);
    assert_eq!(plan.lan_roots, ["team0"]);
    // The configured name stays the resolved name; only the root is bound.
    assert_eq!(plan.lan, ["eth3"]);
}

#[test]
fn master_without_kind_is_promoted() {
    let links = vec![link(40, "m0"), link(41, "eth3").master(40)];
    let plan = run(&["eth3"], &[], &[links]);
    assert_eq!(set(&plan), ["40 in lan_ingress_l2", "40 eg lan_egress_l2"]);
}

#[test]
fn l3_devices_use_l3_programs_per_device() {
    let links = vec![link(50, "wg0").arphrd(NONE), link(51, "ppp0").arphrd(PPP)];
    let plan = run(&["wg0"], &["ppp0"], &[links]);
    assert_eq!(
        set(&plan),
        [
            "50 in lan_ingress_l3",
            "50 eg lan_egress_l3",
            "51 in wan_ingress_l3",
            "51 eg wan_egress_l3",
        ]
    );

    // Ports classify by their own ARPHRD, not the root's.
    let mut links = bridge();
    links.push(link(13, "p3").master(10).arphrd(NONE));
    let plan = run(&["br0"], &[], &[links]);
    assert!(set(&plan).contains(&"13 in lan_ingress_l3".to_string()));
    assert!(set(&plan).contains(&"13 eg lan_egress_l3".to_string()));
    assert!(set(&plan).contains(&"12 eg lan_egress_l2".to_string()));
}

#[test]
fn unresolved_auto_is_pending_without_dropping_explicit_entries() {
    for auto in ["auto", "AUTO", " auto ", ""] {
        let plan = run(&[auto, "eth1"], &[auto], &[base()]);
        assert_eq!(plan.lan, ["eth1"], "{auto:?}");
        assert!(plan.wan.is_empty() && plan.wan_roots.is_empty(), "{auto:?}");
        assert_eq!(
            plan.unbound,
            [(auto.to_string(), UnboundReason::AutoUnresolved)],
            "{auto:?}"
        );
        assert_eq!(set(&plan), ["3 in lan_ingress_l2", "3 eg lan_egress_l2"]);
        assert_eq!(bound(&plan, "eth1"), ids(&[3]));
    }
}

#[test]
fn resolved_auto_follows_default_route_and_dedups() {
    let mut topo = topology(&[base()]);
    topo.default_route = Some("ens3".into());
    let plan = plan(
        &strings(&["auto", "ens3", "eth1"]),
        &strings(&[" Auto "]),
        &topo,
    );
    assert_eq!(plan.lan, ["ens3", "eth1"]);
    assert_eq!(plan.wan, ["ens3"]);
    assert!(plan.unbound.is_empty());
    assert_eq!(
        set(&plan),
        [
            "2 in lan_ingress_l2",
            "2 eg wan_egress_l2",
            "3 in lan_ingress_l2",
            "3 eg lan_egress_l2",
        ]
    );

    // Resolved to a link that is gone: reported under the entry as written.
    topo.default_route = Some("gone0".into());
    let plan = planned(&["auto"], &[], &topo);
    assert_eq!(plan.lan, ["gone0"]);
    assert_eq!(plan.unbound, [("auto".to_string(), UnboundReason::Absent)]);
}

#[test]
fn absent_names_are_unbound_and_not_bound_entries() {
    let plan = run(&["nope", "ens3"], &["eth1"], &[base()]);
    assert_eq!(plan.unbound, [("nope".to_string(), UnboundReason::Absent)]);
    assert_eq!(plan.lan, ["nope", "ens3"]);
    assert_eq!(plan.bound.len(), 2, "{:?}", plan.bound);
    assert_eq!(bound(&plan, "ens3"), ids(&[2]));
    assert_eq!(plan.lan_roots, ["ens3"]);

    // A name in both lists is one absent entry, reported once.
    let plan = run(&["nope"], &["nope"], &[base()]);
    assert_eq!(plan.unbound, [("nope".to_string(), UnboundReason::Absent)]);
    assert!(plan.bindings.is_empty() && plan.bound.is_empty());
}

#[test]
fn bound_entries_cover_roots_and_bridge_ports() {
    let plan = run(&["br0", "ens3"], &["eth1"], &[base(), bridge()]);
    assert_eq!(bound(&plan, "br0"), ids(&[10, 11, 12]));
    assert_eq!(bound(&plan, "ens3"), ids(&[2]));
    assert_eq!(bound(&plan, "eth1"), ids(&[3]));
    let plan = run(&["ens3"], &["bond0", "eth1"], &[base(), bond()]);
    assert_eq!(bound(&plan, "bond0"), ids(&[20]));
}
#[test]
fn unsupported_nesting_refuses_only_the_affected_entry() {
    // bridge enslaved to a bond, bond enslaved to a bridge: loop.
    let looped = vec![
        link(10, "br0").kind("bridge").master(20),
        link(20, "bond0").kind("bond").master(10),
        link(21, "m1").master(20),
    ];
    for name in ["br0", "bond0", "m1"] {
        let plan = plan(
            &strings(&[name]),
            &[],
            &topology(std::slice::from_ref(&looped)),
        );
        assert_eq!(
            plan.unbound,
            [(
                name.into(),
                UnboundReason::Refused(RefusedReason::UnsupportedNesting)
            )],
            "{name}"
        );
        assert!(plan.bindings.is_empty());
    }
    // bridge under bridge, bond under bond, three levels, own master.
    let cases: Vec<Vec<LinkSnapshot>> = vec![
        vec![
            link(1, "a").kind("bridge"),
            link(2, "b").kind("bridge").master(1),
            link(3, "c").master(2),
        ],
        vec![
            link(1, "a").kind("bond"),
            link(2, "b").kind("bond").master(1),
            link(3, "c").master(2),
        ],
        vec![
            link(1, "a").kind("bridge").master(4),
            link(2, "b").kind("bond").master(1),
            link(4, "x").kind("bridge"),
            link(3, "c").master(2),
        ],
        vec![
            link(1, "a").kind("bridge").master(1),
            link(2, "c").master(1),
        ],
    ];
    for (index, links) in cases.iter().enumerate() {
        let result = plan(
            &strings(&["c"]),
            &[],
            &topology(std::slice::from_ref(links)),
        );
        assert_eq!(
            result.unbound,
            [(
                "c".into(),
                UnboundReason::Refused(RefusedReason::UnsupportedNesting)
            )],
            "case {index}"
        );
        assert!(result.bindings.is_empty());
    }
    let plan = plan(&strings(&["ens3", "m1"]), &[], &topology(&[base(), looped]));
    assert_eq!(set(&plan), ["2 in lan_ingress_l2", "2 eg lan_egress_l2"]);
    assert_eq!(
        plan.unbound,
        [(
            "m1".into(),
            UnboundReason::Refused(RefusedReason::UnsupportedNesting)
        )]
    );
}

#[test]
fn bond_or_bridge_under_other_master_stays_the_root() {
    let links = vec![
        link(30, "vrf0").kind("vrf"),
        link(10, "br0").kind("bridge").master(30),
        link(11, "p1").master(10),
    ];
    let plan = run(&["p1"], &[], &[links]);
    assert_eq!(plan.lan_roots, ["br0"]);
    assert_eq!(bound(&plan, "p1"), ids(&[10, 11]));
}

#[test]
fn local_ip_interface_is_the_canonical_root_the_binding_uses() {
    let topo = topology(&[base(), bridge()]);
    // A port binds its bridge: the address is the bridge's.
    let plan = planned(&["nope", "p1"], &["ens3"], &topo);
    assert_eq!(local_ip_interface(&plan), Some("br0"));

    let plan = planned(&[], &["eth1", "ens3"], &topo);
    assert_eq!(local_ip_interface(&plan), Some("eth1"));

    let plan = planned(&["nope"], &["ens3"], &topo);
    assert_eq!(local_ip_interface(&plan), Some("ens3"));

    // A vrf member binds itself, so its own address is used, not the vrf's.
    let vrf = topology(&[vec![
        link(30, "vrf0").kind("vrf"),
        link(31, "eth2").master(30),
    ]]);
    let plan = planned(&["eth2"], &[], &vrf);
    assert_eq!(local_ip_interface(&plan), Some("eth2"));

    // A bond that is a bridge port resolves to the bridge, member or not.
    let nested = topology(&[bond_in_bridge()]);
    for lan in ["m1", "bond0", "p1"] {
        let plan = planned(&[lan], &[], &nested);
        assert_eq!(local_ip_interface(&plan), Some("br0"), "{lan}");
    }

    // Unresolved auto and nothing configured: none.
    let plan = planned(&["auto"], &[], &topo);
    assert_eq!(local_ip_interface(&plan), None);
    assert_eq!(local_ip(&plan), 0);
    let plan = planned(&[], &[], &topo);
    assert_eq!(local_ip_interface(&plan), None);
}

#[test]
fn default_route_read_error_is_an_error_not_no_route() {
    let error = default_route(Err(io::Error::from_raw_os_error(libc::EIO))).unwrap_err();
    assert!(format!("{error:#}").contains("/proc/net/route"));
    let header =
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n";
    let route = format!("{header}eth0\t00000000\t0102A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n");
    assert_eq!(default_route(Ok(route)).unwrap().as_deref(), Some("eth0"));
    assert_eq!(default_route(Ok(header.into())).unwrap(), None);
}

#[test]
fn dump_retry_stops_at_the_attempt_limit() {
    let interrupted = || io::Error::from(io::ErrorKind::Interrupted);
    let mut calls = 0;
    let ok = retry_interrupted(|| {
        calls += 1;
        if calls < DUMP_ATTEMPTS {
            Err(interrupted())
        } else {
            Ok(calls)
        }
    });
    assert_eq!(ok.unwrap(), DUMP_ATTEMPTS);

    let mut calls = 0;
    let err = retry_interrupted(|| -> io::Result<()> {
        calls += 1;
        Err(interrupted())
    })
    .unwrap_err();
    assert_eq!(
        (calls, err.kind()),
        (DUMP_ATTEMPTS, io::ErrorKind::Interrupted)
    );

    let mut calls = 0;
    let err = retry_interrupted(|| -> io::Result<()> {
        calls += 1;
        Err(io::Error::from(io::ErrorKind::InvalidData))
    })
    .unwrap_err();
    assert_eq!((calls, err.kind()), (1, io::ErrorKind::InvalidData));
}

const LOOPBACK: u16 = 772;
const IPGRE: u16 = 778;
const IP6GRE: u16 = 823;
const P2P: u32 = libc::IFF_POINTOPOINT as u32;
const BROADCAST: u32 = libc::IFF_BROADCAST as u32;

#[test]
fn framing_table() {
    use Framing::*;
    for (arphrd, flags, want) in [
        (1, 0, L2),
        (0xfffe, 0, L3),
        (512, 0, L3),
        (519, 0, L3),
        (768, 0, L3),
        (769, 0, L3),
        (776, 0, L3),
        (IPGRE, P2P, L3),
        (IP6GRE, P2P, L3),
        (IPGRE, P2P | BROADCAST, Unsupported),
        (IP6GRE, P2P | BROADCAST, Unsupported),
        (IPGRE, 0, Unsupported),
        (IP6GRE, BROADCAST, Unsupported),
        (LOOPBACK, 0, Unsupported),
        (32, 0, Unsupported),
        (280, 0, Unsupported),
        (803, 0, Unsupported),
        (804, 0, Unsupported),
        (824, 0, Unsupported),
        (825, 0, Unsupported),
        (0xffff, 0, Unsupported),
        (778 + 1, 0, Unsupported),
    ] {
        assert_eq!(Framing::of(arphrd, flags), want, "{arphrd} {flags:#x}");
    }
    // Ethernet framing never depends on flags.
    assert_eq!(Framing::of(1, P2P | BROADCAST), L2);
}

fn refused(arphrd: u16) -> UnboundReason {
    UnboundReason::Refused(RefusedReason::UnsupportedType { arphrd })
}

#[test]
fn unsupported_roots_are_refused_per_entry_and_bind_nothing() {
    let links = vec![
        link(1, "lo").arphrd(LOOPBACK).flags(P2P),
        link(2, "ib0").arphrd(32),
        link(3, "vcan0").arphrd(280),
        link(4, "gre1").arphrd(IPGRE).flags(P2P | BROADCAST),
        link(5, "gre2").arphrd(IPGRE),
        link(6, "ens3"),
    ];
    let plan = run(&["ens3", "lo", "ib0", "gre1"], &["vcan0", "gre2"], &[links]);
    assert_eq!(set(&plan), ["6 in lan_ingress_l2", "6 eg lan_egress_l2"]);
    assert_eq!(
        plan.unbound,
        [
            ("lo".to_string(), refused(LOOPBACK)),
            ("ib0".to_string(), refused(32)),
            ("gre1".to_string(), refused(IPGRE)),
            ("vcan0".to_string(), refused(280)),
            ("gre2".to_string(), refused(IPGRE)),
        ]
    );
    // Refused entries derive nothing; the bindable entry does.
    assert_eq!(bound(&plan, "ens3"), ids(&[6]));
    assert_eq!(plan.lan_roots, ["ens3"]);
    assert!(plan.wan_roots.is_empty());
}

#[test]
fn vrf_root_is_refused_while_its_member_binds_itself() {
    let links = vec![link(30, "vrf0").kind("vrf"), link(31, "m1").master(30)];
    let plan = run(&["vrf0"], &["m1"], std::slice::from_ref(&links));
    assert_eq!(
        plan.unbound,
        [(
            "vrf0".to_string(),
            UnboundReason::Refused(RefusedReason::VrfRoot)
        )]
    );
    assert_eq!(set(&plan), ["31 in wan_ingress_l2", "31 eg wan_egress_l2"]);
    assert_eq!(
        plan.wan_roots,
        [(NonZeroU32::new(31).unwrap(), "m1".to_string())]
    );
    // The member alone is fine.
    let plan = run(&["m1"], &[], &[links]);
    assert!(plan.unbound.is_empty());
}

#[test]
fn honk_owned_links_are_refused_even_when_absent() {
    let links = vec![link(40, "dae0")];
    let plan = run(&["dae0", "dae0peer"], &[], &[base(), links]);
    assert!(plan.bindings.is_empty());
    assert_eq!(
        plan.unbound,
        [
            (
                "dae0".to_string(),
                UnboundReason::Refused(RefusedReason::OwnedLink)
            ),
            (
                "dae0peer".to_string(),
                UnboundReason::Refused(RefusedReason::OwnedLink)
            ),
        ]
    );
}

#[test]
fn non_ethernet_bond_root_is_refused() {
    // An INFINIBAND bond is refused as a root; its members are never bound.
    let links = vec![
        link(20, "bond0").kind("bond").arphrd(32),
        link(21, "m1").master(20).arphrd(32),
    ];
    for entry in ["bond0", "m1"] {
        let plan = run(&[entry], &[], std::slice::from_ref(&links));
        assert!(plan.bindings.is_empty(), "{entry}");
        assert_eq!(plan.unbound, [(entry.to_string(), refused(32))], "{entry}");
    }
}

#[test]
fn unsupported_bridge_ports_are_skipped_silently() {
    let mut links = bridge();
    links.push(link(13, "p3").master(10).arphrd(32));
    let plan = run(&["br0"], &[], &[links]);
    assert!(plan.unbound.is_empty());
    assert!(set(&plan).iter().all(|b| !b.starts_with("13 ")));
    assert!(set(&plan).contains(&"11 in lan_ingress_l2".to_string()));
}
#[test]
fn local_ip_interface_never_names_a_refused_root() {
    let vrf = vec![link(30, "vrf0").kind("vrf"), link(31, "m1").master(30)];
    let topo = topology(&[base(), vrf]);
    // `lo`, a vrf root and `dae0` are refused: the first bindable root wins.
    let plan = planned(&["lo", "vrf0", "dae0", "ens3"], &[], &topo);
    assert_eq!(local_ip_interface(&plan), Some("ens3"));
    // Refused LAN entries leave the WAN root as the source address.
    let plan = planned(&["lo"], &["eth1"], &topo);
    assert_eq!(local_ip_interface(&plan), Some("eth1"));
    // Nothing bindable: no address, never `lo`'s.
    let plan = planned(&["lo", "vrf0"], &[], &topo);
    assert_eq!(local_ip_interface(&plan), None);
    assert_eq!(local_ip(&plan), 0);
}

#[test]
fn commit_replaces_existing_add_and_ignores_missing_removals() {
    use Direction::{Egress, Ingress};
    use TcProgram::{LanEgressL2, LanIngressL2, WanEgressL2, WanIngressL3};

    let binding = |index, direction, program| Binding {
        ifindex: NonZeroU32::new(index).unwrap(),
        direction,
        program,
        interface: format!("v{index}"),
    };
    let fd = || -> OwnedLink { OwnedLink::Tcx(std::fs::File::open("/dev/null").unwrap().into()) };

    let old = binding(2, Ingress, LanIngressL2);
    let other = binding(3, Egress, LanEgressL2);
    let mut owned = vec![(old.clone(), 10, fd()), (other.clone(), 11, fd())];
    let first_fd = owned[0].2.tcx_raw_fd().unwrap();
    let updated = binding(2, Ingress, WanIngressL3);
    let commit = BindingCommit {
        add: vec![(updated.clone(), 12, fd())],
        remove: vec![(NonZeroU32::new(99).unwrap(), Egress)],
        reprogram: vec![(other.ifindex, other.direction, WanEgressL2)],
        rename: vec![
            (other.ifindex, other.direction, "p9".into()),
            (NonZeroU32::new(99).unwrap(), Egress, "gone".into()),
        ],
    };
    assert_eq!(
        commit.keys_after(&[old.key(), other.key()]),
        [old.key(), other.key()]
    );
    let closed = commit.apply_to(&mut owned);
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0].tcx_raw_fd(), Some(first_fd));
    assert_eq!(owned.len(), 2);
    assert_eq!(owned[0].0, updated);
    assert_eq!(owned[0].1, 12);
    assert_eq!(owned[1].0.program, WanEgressL2);
    assert_eq!(owned[1].0.interface, "p9");
    assert_eq!(owned[1].1, 11, "a rename keeps the link");

    let commit = BindingCommit {
        remove: vec![updated.key()],
        ..BindingCommit::default()
    };
    assert_eq!(
        commit.keys_after(&[updated.key(), other.key()]),
        [other.key()]
    );
    assert_eq!(commit.apply_to(&mut owned).len(), 1);
    assert_eq!(owned.len(), 1);
    assert_eq!(owned[0].0.key(), other.key());
    assert!(BindingCommit::default().is_empty());

    let cls_binding = binding(4, Ingress, LanIngressL2);
    let cls = ClsactBinding {
        ifindex: cls_binding.ifindex,
        direction: Ingress,
        handle: 0x484b_0001,
        priority: 1,
    };
    let cloned = OwnedLink::Clsact(cls).try_clone().unwrap();
    assert!(cloned.tcx_raw_fd().is_none());
    drop(cloned);
    let mut cls_owned = vec![(cls_binding.clone(), cls.handle, OwnedLink::Clsact(cls))];
    let cls_commit = BindingCommit {
        reprogram: vec![(cls_binding.ifindex, Ingress, WanIngressL3)],
        ..BindingCommit::default()
    };
    assert!(cls_commit.apply_to(&mut cls_owned).is_empty());
    assert_eq!(cls_owned[0].0.program, WanIngressL3);
}

const UP: u32 = (libc::IFF_UP | libc::IFF_LOWER_UP) as u32;
const WLAN0: u32 = 1047;
const RMNET: u32 = 1034;
const DUMMY0: u32 = 1002;
const IPSEC57: u32 = 1090;
const WLAN0_LOCAL: u32 = 1048;
const LEGACY_SYSTEM: u32 = 98;
const LEGACY_NETWORK: u32 = 99;
const LOCAL_NETWORK: u32 = 97;
const MAIN: u32 = 254;

fn lookup(priority: u32, table: u32) -> RuleSnapshot {
    RuleSnapshot {
        priority,
        action: FR_ACT_TO_TBL,
        table,
        ..Default::default()
    }
}

fn marked(mut rule: RuleSnapshot, fwmark: u32, fwmask: u32) -> RuleSnapshot {
    rule.fwmark = fwmark;
    rule.fwmask = fwmask;
    rule
}

fn from_lo(mut rule: RuleSnapshot) -> RuleSnapshot {
    rule.iifname = Some("lo".into());
    rule
}

fn uids(mut rule: RuleSnapshot, start: u32, end: u32) -> RuleSnapshot {
    rule.uid_range = Some((start, end));
    rule
}

fn unicast(table: u32, oif: u32, metric: u32) -> DefaultRoute {
    DefaultRoute {
        table,
        kind: libc::RTN_UNICAST,
        oif: Some(oif),
        metric,
    }
}

/// `ip rule` on a Pixel 7 Pro (Android 16) on Wi-Fi, one rule per kind.
fn android_wifi_rules(default_network: u32) -> Vec<RuleSnapshot> {
    let mut oif_dummy = from_lo(uids(lookup(11_000, DUMMY0), 0, 0));
    oif_dummy.oifname = Some("dummy0".into());
    let mut oif_wlan = from_lo(lookup(17_000, WLAN0));
    oif_wlan.oifname = Some("wlan0".into());
    let mut to_dns = lookup(12_400, WLAN0);
    to_dns.dst_len = 32;
    vec![
        lookup(0, 255),
        marked(lookup(10_000, LEGACY_SYSTEM), 0xc_0000, 0xd_0000),
        oif_dummy,
        to_dns,
        lookup(12_500, MAIN),
        uids(
            from_lo(marked(lookup(15_040, WLAN0), 0x1_0064, 0x1_ffff)),
            10_125,
            10_125,
        ),
        from_lo(marked(lookup(16_000, WLAN0), 0x1_0064, 0x1_ffff)),
        oif_wlan,
        marked(lookup(18_000, LEGACY_SYSTEM), 0, 0x1_0000),
        marked(lookup(19_000, LEGACY_NETWORK), 0, 0x1_0000),
        marked(lookup(20_000, LOCAL_NETWORK), 0, 0x1_0000),
        from_lo(marked(lookup(23_000, WLAN0), 0x64, 0x1_ffff)),
        uids(
            from_lo(marked(lookup(25_000, WLAN0 + 1), 0, 0x1_0000)),
            10_125,
            10_125,
        ),
        uids(
            from_lo(marked(lookup(29_040, WLAN0), 0, 0xffff)),
            10_125,
            10_125,
        ),
        from_lo(marked(lookup(31_000, default_network), 0, 0xffff)),
        RuleSnapshot {
            priority: 32_000,
            action: FR_ACT_UNREACHABLE,
            ..Default::default()
        },
    ]
}

fn android_links() -> Vec<LinkSnapshot> {
    vec![
        link(2, "dummy0").kind("dummy").flags(UP),
        link(34, "rmnet_data1").arphrd(519).flags(UP),
        link(47, "wlan0").flags(UP),
        link(90, "ipsec57").arphrd(libc::ARPHRD_NONE).flags(UP),
    ]
}

fn android_routes() -> Vec<DefaultRoute> {
    vec![
        unicast(WLAN0, 47, 0),
        unicast(DUMMY0, 2, 0),
        unicast(RMNET, 34, 0),
    ]
}

#[test]
fn auto_follows_the_android_default_network_rule() {
    let (routes, links) = (android_routes(), android_links());
    let wifi = policy_default_route(&android_wifi_rules(WLAN0), &routes, &links);
    assert_eq!(wifi.as_deref(), Some("wlan0"));
    // A Wi-Fi to cellular switch only moves the 31000 rule; both tables keep a default.
    let cellular = policy_default_route(&android_wifi_rules(RMNET), &routes, &links);
    assert_eq!(cellular.as_deref(), Some("rmnet_data1"));
}

#[test]
fn auto_walks_past_vpn_and_dummy_tables_to_the_underlying_network() {
    // Google VPN on a Pixel: the 27000 VPN rule also captures uid 0.
    let mut rules = android_wifi_rules(WLAN0);
    rules.push(from_lo(marked(lookup(26_000, WLAN0_LOCAL), 0, 0x1_0000)));
    rules.push(uids(
        from_lo(marked(lookup(27_000, IPSEC57), 0, 0x3_0000)),
        0,
        99_999,
    ));
    rules.push(lookup(30_000, DUMMY0));
    let mut routes = android_routes();
    routes.push(unicast(IPSEC57, 90, 0));
    let links = android_links();
    assert_eq!(
        policy_default_route(&rules, &routes, &links).as_deref(),
        Some("wlan0")
    );

    // dummy0 alone is no WAN.
    let routes = [unicast(DUMMY0, 2, 0)];
    assert_eq!(policy_default_route(&rules, &routes, &links), None);
}

#[test]
fn auto_skips_links_that_are_not_running() {
    let rules = [lookup(100, WLAN0), lookup(200, RMNET)];
    let routes = android_routes();
    let mut links = android_links();
    links[2] = link(47, "wlan0").flags(libc::IFF_UP as u32);
    assert_eq!(
        policy_default_route(&rules, &routes, &links).as_deref(),
        Some("rmnet_data1")
    );
}

#[test]
fn auto_stops_where_the_kernel_would() {
    let routes = android_routes();
    let links = android_links();
    let unreachable = RuleSnapshot {
        priority: 50,
        action: FR_ACT_UNREACHABLE,
        ..Default::default()
    };
    let rules = [unreachable, lookup(100, WLAN0)];
    assert_eq!(policy_default_route(&rules, &routes, &links), None);

    // An unreachable default stops the walk; a throw default passes to the next rule.
    let rules = [lookup(100, 7), lookup(200, WLAN0)];
    let stop = DefaultRoute {
        table: 7,
        kind: libc::RTN_UNREACHABLE,
        oif: None,
        metric: 0,
    };
    let mut blocked = routes.clone();
    blocked.push(stop);
    assert_eq!(policy_default_route(&rules, &blocked, &links), None);
    let mut thrown = routes.clone();
    thrown.push(DefaultRoute {
        kind: libc::RTN_THROW,
        ..stop
    });
    thrown.push(unicast(7, 34, 10));
    assert_eq!(
        policy_default_route(&rules, &thrown, &links).as_deref(),
        Some("wlan0")
    );
}

#[test]
fn auto_ignores_rules_an_unmarked_root_packet_does_not_match() {
    let routes = android_routes();
    let links = android_links();
    let mut suppressed = lookup(10, RMNET);
    suppressed.suppress_prefixlen = Some(0);
    let mut inverted = lookup(20, RMNET);
    inverted.flags = FIB_RULE_INVERT;
    let mut foreign_iif = lookup(30, RMNET);
    foreign_iif.iifname = Some("wlan0".into());
    let mut port = lookup(40, RMNET);
    port.other_selector = true;
    let mut goto = lookup(50, RMNET);
    goto.action = 2;
    let rules = [
        suppressed,
        inverted,
        foreign_iif,
        port,
        goto,
        marked(lookup(60, RMNET), 0x64, u32::MAX),
        uids(lookup(70, RMNET), 1000, 99_999),
        lookup(100, WLAN0),
    ];
    assert_eq!(
        policy_default_route(&rules, &routes, &links).as_deref(),
        Some("wlan0")
    );
}

#[test]
fn auto_breaks_ties_in_a_table_by_metric_then_ifindex() {
    let links = [
        link(3, "eth1").flags(UP),
        link(4, "eth0").flags(UP),
        link(5, "eth2").flags(UP),
    ];
    let routes = [unicast(1, 5, 100), unicast(1, 4, 50), unicast(1, 3, 50)];
    let rules = [lookup(1, 1)];
    assert_eq!(
        policy_default_route(&rules, &routes, &links).as_deref(),
        Some("eth1")
    );
}
