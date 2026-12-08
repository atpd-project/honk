use std::fmt::Write as _;

use stats_alloc::{Region, Stats};

use super::{ConnectionInfo, GeoRequirements, GeoSourceSet, Router, SharedMatchers};
use crate::dns::routing::DnsRouter;
use crate::test_support::{GLOBAL, run_exact_in_child};

const CHILD: &str = "HONK_ROUTING_MEMORY_CHILD";
const NAME: &str = "routing::memory_tests::android_profile_matchers_stay_within_heap_budget";

/// The geosite selectors of the Android profile whose device footprint
/// motivated this budget, plus inline rules of the same shape and size.
const GEOSITES: &[&str] = &[
    "adblockplus",
    "alibaba",
    "anthropic",
    "apple@cn",
    "category-ads-all",
    "category-games@cn",
    "category-httpdns-cn",
    "cn",
    "geolocation-!cn",
    "google",
    "google-cn",
    "netflix",
    "openai",
    "private",
    "youtube",
];

fn profile() -> honk_config::Config {
    let mut routing = String::new();
    for code in GEOSITES {
        writeln!(routing, "    domain(geosite: {code}) -> proxy").unwrap();
    }
    for chunk in (0..2164).collect::<Vec<_>>().chunks(100) {
        let names: Vec<_> = chunk
            .iter()
            .map(|i| format!("full: host{i}.example.com"))
            .collect();
        writeln!(routing, "    domain({}) -> direct", names.join(", ")).unwrap();
    }
    for chunk in (0..1164).collect::<Vec<_>>().chunks(100) {
        let names: Vec<_> = chunk
            .iter()
            .map(|i| format!("suffix: zone{i}.example.net"))
            .collect();
        writeln!(routing, "    domain({}) -> direct", names.join(", ")).unwrap();
    }
    for i in 0..29 {
        writeln!(
            routing,
            "    domain(regex: '^r[0-9]+-{i}\\.example\\.org$') -> direct"
        )
        .unwrap();
    }
    let source = format!(
        "dns {{
    upstream {{
        local: 'udp://127.0.0.1:53'
        remote: 'udp://8.8.8.8:53'
    }}
    routing {{
        request {{
            qname(geosite: category-ads-all, geosite: adblockplus) -> reject
            qname(geosite: cn, geosite: apple@cn, geosite: private) -> local
            qname(geosite: geolocation-!cn) -> remote
            fallback: local
        }}
        response {{
            ip(geoip: cn, geoip: private) -> accept
            fallback: remote
        }}
    }}
}}
routing {{
{routing}    dip(geoip: telegram) -> proxy
    dip(geoip: cn, geoip: private) -> direct
    fallback: proxy
}}"
    );
    honk_config::parser::parse_dae_config(&source).unwrap()
}

struct Stage {
    name: &'static str,
    stats: Stats,
}

fn live(stats: &Stats) -> isize {
    stats.bytes_allocated as isize - stats.bytes_deallocated as isize
}

fn report(stages: &[Stage], retained: isize) -> String {
    let mut out = String::from(
        "### Routing matcher heap (Android profile)\n\n| stage | allocations | bytes allocated | live bytes |\n|---|---:|---:|---:|\n",
    );
    for stage in stages {
        writeln!(
            out,
            "| {} | {} | {} | {} |",
            stage.name,
            stage.stats.allocations,
            stage.stats.bytes_allocated,
            live(&stage.stats)
        )
        .unwrap();
    }
    writeln!(out, "\nretained after the build: {retained} bytes").unwrap();
    out
}

/// Retained matchers and the allocation churn of building them are what
/// Scudo keeps resident on Android, where the default allocator returns
/// little of a fragmented heap.
#[test]
fn android_profile_matchers_stay_within_heap_budget() {
    if run_exact_in_child(CHILD, NAME) {
        return;
    }
    super::tests::use_repo_geo_assets();
    let config = profile();
    let modes = config.experimental.clash_api.effective_modes();
    let requirements = GeoRequirements::for_traffic(&config.routing.rules)
        .union(&DnsRouter::geo_requirements(&config.dns));

    let total = Region::new(GLOBAL);
    let region = Region::new(GLOBAL);
    let sources = GeoSourceSet::load(&requirements);
    let load = region.change();
    let region = Region::new(GLOBAL);
    let mut shared = SharedMatchers::default();
    let router =
        Router::from_config_sharing(&config.routing, &modes, &sources, &mut shared).unwrap();
    let traffic = region.change();
    let region = Region::new(GLOBAL);
    let dns = DnsRouter::new_sharing(&config.dns, &modes, &sources, &mut shared).unwrap();
    let dns_build = region.change();
    drop((sources, shared));
    let retained = live(&total.change());

    let stages = [
        Stage {
            name: "geo index load",
            stats: load,
        },
        Stage {
            name: "traffic router",
            stats: traffic,
        },
        Stage {
            name: "DNS router",
            stats: dns_build,
        },
    ];
    let report = report(&stages, retained);
    println!("{report}");
    if let Some(summary) = std::env::var_os("GITHUB_STEP_SUMMARY") {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(summary)
            .unwrap();
        file.write_all(report.as_bytes()).unwrap();
    }

    let conn = |domain: &str| ConnectionInfo {
        domain: Some(domain.into()),
        dst_ip: "1.2.3.4".parse().unwrap(),
        dst_port: 443,
        src_ip: "10.88.0.2".parse().unwrap(),
        src_port: 12345,
        protocol: "tcp",
        process_name: None,
        mac: None,
        dscp: None,
        clash_mode: 0,
    };
    assert_eq!(router.route(&conn("www.google.com")), "proxy");
    assert_eq!(router.route(&conn("host2163.example.com")), "direct");
    assert_eq!(router.route(&conn("a.zone1163.example.net")), "direct");
    assert_eq!(router.route(&conn("r7-28.example.org")), "direct");
    drop(dns);

    // Measured with the pinned assets: 3.36 MB retained, 50.2 MB and 136.1k
    // allocations in total. Before geoip decoding skipped unreferenced codes
    // and geosite regexes were compiled only into the set: 185.6 MB, 454k;
    // before inline regexes were, 142.2k.
    const MIB: isize = 1 << 20;
    assert!(retained < 4 * MIB, "{report}");
    let allocated: u64 = stages
        .iter()
        .map(|stage| stage.stats.bytes_allocated as u64)
        .sum();
    assert!(allocated < 56 * MIB as u64, "{report}");
    let allocations: usize = stages.iter().map(|stage| stage.stats.allocations).sum();
    assert!(allocations < 139_000, "{report}");
}
