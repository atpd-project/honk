#![cfg(feature = "rprx")]

use honk_config::node::{
    Node, OutboundConfig, Udp443Policy, VlessConfig, VlessMultiplex, VlessUdpMux,
};
use honk_group::urltest::try_probe_runtime;
use honk_outbound::proxy::{PacketRejection, WarmRequirement};
use honk_outbound::runtime::OutboundRuntimeRegistry;

fn cold_probe_vless_node(name: &str) -> Node {
    let limit = std::num::NonZeroU16::new(8).unwrap();
    let mut node = Node {
        name: name.into(),
        address: "127.0.0.1:443".into(),
        host: "127.0.0.1".into(),
        port: 443,
        outbound: OutboundConfig::Vless(VlessConfig {
            uuid: Some("00000000-0000-4000-8000-000000000001".into()),
            multiplex: VlessMultiplex::Xray {
                tcp: Some(limit),
                udp: VlessUdpMux::Separate(limit),
                udp443: Udp443Policy::Reject,
            },
            ..Default::default()
        }),
        ..Default::default()
    };
    node.id = node.derive_id();
    node
}

#[test]
fn cold_http_and_udp_probes_share_exhausted_generation_and_dns_carrier_gate() {
    let node = cold_probe_vless_node("carrier-cold-probes");
    let (generation, _) = OutboundRuntimeRegistry::build_reusing_with_dial_ceiling(
        std::slice::from_ref(&node),
        1,
        1,
        1,
        false,
        None,
    )
    .unwrap();
    let dns = generation.fork_for_dns().unwrap();
    let held = dns.get(&node.id).unwrap().acquire_vless_carrier().unwrap();
    let (http, http_guard) =
        try_probe_runtime(&generation, &node, WarmRequirement::Session).unwrap();
    let (udp, udp_guard) = try_probe_runtime(&dns, &node, WarmRequirement::Udp).unwrap();
    assert!(http_guard.is_some());
    assert!(udp_guard.is_some());
    for runtime in [&http, &udp] {
        let error = runtime.acquire_vless_carrier().unwrap_err();
        assert!(matches!(
            error.downcast_ref::<PacketRejection>(),
            Some(PacketRejection::Capacity)
        ));
    }

    drop(held);
    let held = http.acquire_vless_carrier().unwrap();
    let error = udp.acquire_vless_carrier().unwrap_err();
    assert!(matches!(
        error.downcast_ref::<PacketRejection>(),
        Some(PacketRejection::Capacity)
    ));
    drop(held);
}

#[test]
fn zero_vless_carrier_ceiling_remains_zero_for_cold_probes() {
    let node = cold_probe_vless_node("carrier-zero");
    let (registry, _) = OutboundRuntimeRegistry::build_reusing_with_dial_ceiling(
        std::slice::from_ref(&node),
        1,
        1,
        0,
        false,
        None,
    )
    .unwrap();
    for requirement in [WarmRequirement::Session, WarmRequirement::Udp] {
        let (runtime, guard) = try_probe_runtime(&registry, &node, requirement).unwrap();
        assert!(guard.is_some());
        let error = runtime.acquire_vless_carrier().unwrap_err();
        assert!(matches!(
            error.downcast_ref::<PacketRejection>(),
            Some(PacketRejection::Capacity)
        ));
    }
}
