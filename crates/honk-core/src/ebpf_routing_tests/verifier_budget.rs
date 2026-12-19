//! The #280 policy shape: two `sip && dip && dport` rules ahead of fifteen
//! process-name rules, MAC rules between and after them, and later source,
//! destination and domain rules that keep every fact in use until the end.
//!
//! With facts kept as map pointers the verifier could not merge the paths
//! through the process-name chains and this policy exceeded the
//! 1,000,000-instruction budget on Linux 6.12. This test checks publication
//! and complete decisions, not a particular processed-instruction count.

use super::{assert_route, decision, domain_entry, input, object, outbound_ids};
use honk_config::types::DialMode;
use honk_ebpf_common::DaeParam;
use honk_ebpf_runtime::ebpf::EbpfBackend;
use honk_ebpf_runtime::ebpf::real::RealEbpfBackend;
use honk_ebpf_runtime::routing_matcher::RoutingPushPlan;
use honk_router::{Router, golden};

#[test]
#[ignore = "requires root, Linux 6.12+, and HONK_ROUTING_TEST_OBJECT"]
fn facts_ahead_of_long_process_chains_stay_within_the_verifier_budget() {
    let config = honk_config::Config::from_json_str(
        r#"{
            "route": {
                "rules": [
                    { "name": "r1", "source_ip_cidr": ["198.18.81.2/32"], "ip_cidr": ["198.18.80.2/32"], "port": ["15201"], "outbound": "proxy", "must": true },
                    { "name": "r2", "source_ip_cidr": ["198.18.81.2/32"], "ip_cidr": ["198.18.80.2/32"], "port": ["15202"], "outbound": "proxy", "must": true },
                    { "name": "r3", "process_name": ["dnsmasq", "systemd-resolved"], "network": ["udp"], "port": ["53"], "outbound": "block", "must": true },
                    { "name": "r4", "process_name": ["mosdns", "honk-subsribe", "honk-tool"], "outbound": "block", "must": true },
                    { "name": "r5", "process_name": ["NetworkManager"], "outbound": "block", "must": true },
                    { "name": "r6", "process_name": ["systemd-networkd"], "outbound": "block", "must": true },
                    { "name": "r7", "process_name": ["systemd-resolved"], "outbound": "block", "must": true },
                    { "name": "r8", "process_name": ["dhcpcd"], "outbound": "block", "must": true },
                    { "name": "r9", "mac": ["02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03", "02:00:00:00:00:04"], "outbound": "block", "must": true },
                    { "name": "r10", "mac": ["02:00:00:00:00:05"], "outbound": "block", "must": true },
                    { "name": "r11", "dscp": ["4"], "outbound": "block", "must": true },
                    { "name": "r12", "process_name": ["qbittorrent"], "outbound": "block", "must": true },
                    { "name": "r13", "process_name": ["iris"], "outbound": "block", "must": true },
                    { "name": "r14", "process_name": ["iris-meta"], "outbound": "block", "must": true },
                    { "name": "r15", "process_name": ["sing-box"], "outbound": "block", "must": true },
                    { "name": "r16", "process_name": ["mihomo"], "outbound": "block", "must": true },
                    { "name": "r17", "process_name": ["frpc"], "outbound": "block", "must": true },
                    { "name": "r18", "process_name": ["einat"], "outbound": "block", "must": true },
                    { "name": "r19", "process_name": ["qemu-system-x86"], "outbound": "block", "must": true },
                    { "name": "r20", "process_name": ["pacman"], "outbound": "block", "must": true },
                    { "name": "r21", "mac": ["02:00:00:00:00:06"], "outbound": "block", "must": true },
                    { "name": "r22", "source_ip_cidr": ["198.51.100.24/32"], "not": { "port": ["53"] }, "outbound": "block", "must": true },
                    { "name": "r23", "ip_cidr": ["10.0.0.0/8", "192.168.0.0/16"], "outbound": "block", "must": true },
                    { "name": "r24", "domain_suffix": ["example.net", "example.org"], "outbound": "block" },
                    { "name": "r25", "port": ["14588"], "outbound": "block", "must": true },
                    { "name": "r26", "ip_cidr": ["203.0.113.0/24"], "outbound": "proxy" },
                    { "name": "r27", "domain_suffix": ["example.com"], "outbound": "proxy" },
                    { "name": "r28", "port": ["22", "80", "443", "8080"], "outbound": "proxy" }
                ],
                "final": "direct"
            }
        }"#,
    )
    .unwrap();
    let router = Router::new(&config.routing.rules, "direct").unwrap();
    let mut plan = RoutingPushPlan::compile(&router, &outbound_ids(), DialMode::Domain).unwrap();

    let mut benchmark = golden::connection();
    benchmark.src_ip = "198.18.81.2".parse().unwrap();
    benchmark.dst_ip = "198.18.80.2".parse().unwrap();
    benchmark.dst_port = 15201;
    let mut torrent = golden::connection();
    torrent.process_name = Some("qbittorrent".into());
    let mut lan = golden::connection();
    lan.mac = Some("02:00:00:00:00:06".into());
    let mut private = golden::connection();
    private.dst_ip = "192.168.7.7".parse().unwrap();
    let mut proxied = golden::connection();
    proxied.domain = Some("www.example.com".into());
    proxied.dst_ip = "203.0.113.9".parse().unwrap();
    let mut fallback = golden::connection();
    fallback.dst_port = 9999;

    let learned = [domain_entry(&router, &proxied, "www.example.com")];
    let mut backend =
        RealEbpfBackend::load_routing_test_fixture(&object(), DaeParam::default()).unwrap();
    for enabled in [false, true] {
        plan.enable_trace(enabled);
        backend.publish_routing_plan(&plan, &learned).unwrap();

        for (label, connection, expected) in [
            ("first rule", &benchmark, decision(2, 0, true, 0, 0)),
            ("process name", &torrent, decision(1, 0, true, 0, 11)),
            ("MAC after the chains", &lan, decision(1, 0, true, 0, 20)),
            (
                "destination after the chains",
                &private,
                decision(1, 0, true, 0, 22),
            ),
            (
                "region with a learned domain",
                &proxied,
                decision(2, 0, false, 1, 25),
            ),
            ("fallback", &fallback, decision(0, 0, false, 0, u32::MAX)),
        ] {
            assert_route(&mut backend, label, &input(connection), expected);
        }
    }
}
