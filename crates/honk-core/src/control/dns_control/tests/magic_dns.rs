use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Arc;

use honk_config::dns::{DnsConfig, DnsRequestAction, DnsRequestRouting, DnsRouting, DnsUpstream};
use honk_config::routing::{RoutingCondition, RoutingOutbound, RoutingRule};
use honk_config::types::DnsProtocol;
use honk_tailscale::control::{ControlEvent, DerpMap, DnsMapConfig, MapSnapshot, PeerInfo};
use honk_tailscale::engine::TailscaleEngine;
use honk_tailscale::keys::NodeIdentity;
use honk_tailscale::transport::MarkedDirectTransport;

use super::*;
use crate::dns::forwarder::{DnsForwarder, build_dns_query, extract_answer_ips};
use crate::dns::projection::RoutingProjectionSnapshot;
use crate::dns::query::{DnsRequestMeta, IngressProfile};
use crate::dns::routing::DnsRouter;
use crate::dns::upstream_pool::UpstreamPool;

fn rcode(wire: &[u8]) -> u8 {
    wire[3] & 0x0f
}

#[tokio::test]
async fn magic_dns_resolves_ts_net_and_search_domain_without_upstream_io() {
    let dns_cfg = DnsConfig {
        upstream: vec![DnsUpstream {
            name: "ts".into(),
            protocol: DnsProtocol::Tailscale,
            address: "ts-home".into(),
            outbound: None,
            tls_server_name: None,
            ..Default::default()
        }],
        routing: DnsRouting {
            request: DnsRequestRouting {
                rules: vec![],
                fallback: DnsRequestAction::Upstream("ts".into()),
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let dns_router = Arc::new(DnsRouter::new_from_dns_config(&dns_cfg).unwrap());
    let pool = Arc::new(UpstreamPool::new(&dns_cfg.upstream, dns_router.clone()).unwrap());

    let identity = NodeIdentity::generate();
    let transport = Arc::new(MarkedDirectTransport::new(0, None));
    let (engine, handle, event_tx) =
        TailscaleEngine::from_manual_snapshot_for_tests(identity, transport, None);
    pool.set_tailscale_handle("ts-home", handle.clone());

    let router = Arc::new(
        Router::new(
            &[RoutingRule {
                name: "tailnet-domain".into(),
                condition: RoutingCondition {
                    domain: vec!["suffix:ts.net".into()],
                    ..Default::default()
                },
                outbound: RoutingOutbound::Simple("ts-home".into()),
                priority: 0,
                must: false,
                mark: 0,
            }],
            "direct",
        )
        .unwrap(),
    );
    let plan = crate::control::routing_matcher::RoutingPushPlan::compile(
        &router,
        &HashMap::from([
            ("direct".to_owned(), 0),
            (
                "ts-home".to_owned(),
                honk_ebpf_common::OutboundIndex::ControlPlaneRouting as u8,
            ),
        ]),
        honk_config::types::DialMode::Domain,
    )
    .unwrap();
    let mut backend = crate::ebpf::mock::MockEbpfBackend::new();
    backend.publish_routing_plan(&plan, &[]).unwrap();
    let ebpf: Arc<RwLock<Box<dyn crate::ebpf::EbpfBackend>>> =
        Arc::new(RwLock::new(Box::new(backend)));

    let forwarder = Arc::new(DnsForwarder::new(
        pool.clone(),
        Arc::new(tokio::sync::Mutex::new(crate::dns::cache::DnsCache::new(
            64,
        ))),
        dns_router,
    ));
    let projection_snapshot = Arc::new(RoutingProjectionSnapshot::new(1, router));
    let runtime = crate::dns::runtime::DnsRuntime::new(crate::dns::runtime::DnsRuntimeParts {
        generation: crate::dns::runtime::RuntimeGeneration::new(1),
        forwarder,
        routing_projection: Arc::clone(&projection_snapshot),
        outbound_runtime: None,
        transport: Arc::new(NoopRuntimeTransport),
    });
    let controller = DnsController::new_with_runtime(
        Arc::new(crate::dns::runtime::DnsServiceProvider::new(runtime)),
        Arc::clone(&ebpf),
        16,
    );

    // 1. Unready tailnet fails closed with SERVFAIL (rcode = 2) and emits no projection.
    let admitted = controller.try_admit_query(false).unwrap();
    let unready_ans = controller
        .answer_query(
            &admitted,
            &build_dns_query("nas.tailnet.ts.net", 1),
            DnsRequestMeta::EMPTY,
            IngressProfile::Internal,
        )
        .await;
    assert_eq!(rcode(unready_ans.wire()), 2);
    assert!(controller.project_routes(&projection_snapshot).is_empty());

    // 2. Feed Self addresses + Peer + MagicDNS domains via manual MapSnapshot.
    let mut hosts = BTreeMap::new();
    hosts.insert(
        "nas.tailnet.ts.net".into(),
        vec![
            IpAddr::from([100, 64, 0, 2]),
            "fd7a:115c:a1e0::2".parse().unwrap(),
        ],
    );
    let snap = MapSnapshot {
        packet_filter: Default::default(),
        self_addresses: vec!["100.64.0.10/32".parse().unwrap()],
        peers: vec![PeerInfo {
            id: 2,
            name: "nas.tailnet.ts.net".into(),
            node_key: [7u8; 32],
            disco_key: Some([8u8; 32]),
            addresses: vec![
                "100.64.0.2/32".parse().unwrap(),
                "fd7a:115c:a1e0::2/128".parse().unwrap(),
            ],
            allowed_ips: vec!["100.64.0.2/32".parse().unwrap()],
            endpoints: vec![],
            home_derp: Some(1),
            online: true,
            hybrid: false,
        }],
        derp_map: DerpMap::default(),
        dns_config: Some(DnsMapConfig {
            magic_dns_suffix: Some("tailnet.ts.net".into()),
            domains: vec!["tailnet.ts.net".into()],
            hosts,
        }),
        ..Default::default()
    };
    event_tx.send(ControlEvent::Map(snap)).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !handle.is_ready() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("handle becomes ready");

    // 3. Full `.ts.net` A and AAAA resolution + DomainRouting projection.
    let admitted = controller.try_admit_query(false).unwrap();
    let a_ans = controller
        .answer_query(
            &admitted,
            &build_dns_query("nas.tailnet.ts.net", 1),
            DnsRequestMeta::EMPTY,
            IngressProfile::Internal,
        )
        .await;
    assert_eq!(rcode(a_ans.wire()), 0);
    assert_eq!(
        extract_answer_ips(a_ans.wire()),
        vec![IpAddr::from([100, 64, 0, 2])]
    );

    let projected = controller.project_routes(&projection_snapshot);
    assert!(
        projected
            .iter()
            .any(|(ip, _)| *ip == IpAddr::from([100, 64, 0, 2])),
        "MagicDNS answer must project into DomainRouting"
    );

    let admitted = controller.try_admit_query(false).unwrap();
    let aaaa_ans = controller
        .answer_query(
            &admitted,
            &build_dns_query("nas.tailnet.ts.net", 28),
            DnsRequestMeta::EMPTY,
            IngressProfile::Internal,
        )
        .await;
    assert_eq!(rcode(aaaa_ans.wire()), 0);
    assert_eq!(
        extract_answer_ips(aaaa_ans.wire()),
        vec!["fd7a:115c:a1e0::2".parse::<IpAddr>().unwrap()]
    );

    // 4. Short hostname resolution via MagicDNS search suffix without upstream I/O.
    let admitted = controller.try_admit_query(false).unwrap();
    let short_ans = controller
        .answer_query(
            &admitted,
            &build_dns_query("nas", 1),
            DnsRequestMeta::EMPTY,
            IngressProfile::Internal,
        )
        .await;
    assert_eq!(rcode(short_ans.wire()), 0);
    assert_eq!(
        extract_answer_ips(short_ans.wire()),
        vec![IpAddr::from([100, 64, 0, 2])]
    );

    // 5. PTR reverse lookup.
    let admitted = controller.try_admit_query(false).unwrap();
    let ptr_ans = controller
        .answer_query(
            &admitted,
            &build_dns_query("2.0.64.100.in-addr.arpa", 12),
            DnsRequestMeta::EMPTY,
            IngressProfile::Internal,
        )
        .await;
    assert_eq!(rcode(ptr_ans.wire()), 0);
    assert!(u16::from_be_bytes([ptr_ans.wire()[6], ptr_ans.wire()[7]]) >= 1);

    // 6. An unknown name inside the tailnet suffix yields NXDOMAIN (rcode = 3);
    // another tailnet's name is not ours to deny and fails as SERVFAIL (rcode = 2).
    for (name, expected) in [
        ("missing.tailnet.ts.net", 3),
        ("app.other-tailnet.ts.net", 2),
        ("missing.example.org", 2),
    ] {
        let admitted = controller.try_admit_query(false).unwrap();
        let answer = controller
            .answer_query(
                &admitted,
                &build_dns_query(name, 1),
                DnsRequestMeta::EMPTY,
                IngressProfile::Internal,
            )
            .await;
        assert_eq!(rcode(answer.wire()), expected, "{name}");
    }

    controller.shutdown(Duration::from_secs(2)).await;
    engine.shutdown().await;
}
