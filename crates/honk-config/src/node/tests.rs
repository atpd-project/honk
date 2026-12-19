use super::*;

const VMESS_GOLDEN_LINK: &str = "vmess://eyJwcyI6InZtZXNzIiwiYWRkIjoiZXhhbXBsZS5jb20iLCJwb3J0IjoiNDQzIiwiaWQiOiIwMDAwMDAwMC0wMDAwLTAwMDAtMDAwMC0wMDAwMDAwMDAwMDEiLCJzY3kiOiJhdXRvIiwibmV0IjoidGNwIiwidGxzIjoidGxzIn0";

#[test]
fn test_group_policy_serde_lowercase() {
    assert_eq!(
        serde_json::from_str::<GroupPolicy>("\"selector\"").unwrap(),
        GroupPolicy::Selector
    );
    assert_eq!(
        serde_json::from_str::<GroupPolicy>("\"urltest\"").unwrap(),
        GroupPolicy::URLTest
    );
    assert_eq!(
        serde_json::from_str::<GroupPolicy>("\"loadbalance\"").unwrap(),
        GroupPolicy::LoadBalance
    );
    assert_eq!(
        serde_json::from_str::<GroupPolicy>("\"fallback\"").unwrap(),
        GroupPolicy::Fallback
    );
    // dae-style alias for LoadBalance.
    assert_eq!(
        serde_json::from_str::<GroupPolicy>("\"roundrobin\"").unwrap(),
        GroupPolicy::LoadBalance
    );
    assert_eq!(
        serde_json::to_string(&GroupPolicy::LoadBalance).unwrap(),
        "\"loadbalance\""
    );
    assert_eq!(
        serde_json::to_string(&GroupPolicy::URLTest).unwrap(),
        "\"urltest\""
    );
    assert_eq!(
        serde_json::from_str::<GroupPolicy>("\"score\"").unwrap(),
        GroupPolicy::Score
    );
    assert_eq!(
        serde_json::to_string(&GroupPolicy::Score).unwrap(),
        "\"score\""
    );
}

#[test]
fn test_group_policy_serde_rejects_legacy_honk() {
    assert!(serde_json::from_str::<GroupPolicy>("\"honk\"").is_err());
}

#[test]
fn test_load_balance_strategy_serde_roundtrip() {
    let default_group: Group =
        serde_json::from_str(r#"{"tag":"lb","type":"loadbalance"}"#).unwrap();
    assert_eq!(default_group.strategy, LoadBalanceStrategy::RoundRobin);
    assert!(
        serde_json::to_value(&default_group)
            .unwrap()
            .get("strategy")
            .is_none()
    );

    let ch_group: Group = serde_json::from_str(
        r#"{"tag":"lb","type":"loadbalance","strategy":"consistent-hashing"}"#,
    )
    .unwrap();
    assert_eq!(ch_group.strategy, LoadBalanceStrategy::ConsistentHashing);
    assert_eq!(
        serde_json::to_value(&ch_group).unwrap()["strategy"],
        "consistent-hashing"
    );

    assert_eq!(
        serde_json::from_str::<LoadBalanceStrategy>("\"consistent_hashing\"").unwrap(),
        LoadBalanceStrategy::ConsistentHashing
    );
    assert_eq!(
        serde_json::from_str::<LoadBalanceStrategy>("\"round_robin\"").unwrap(),
        LoadBalanceStrategy::RoundRobin
    );
    assert_eq!(
        serde_json::from_str::<LoadBalanceStrategy>("\"round-robin\"").unwrap(),
        LoadBalanceStrategy::RoundRobin
    );
    assert!(serde_json::from_str::<LoadBalanceStrategy>("\"random\"").is_err());
}

#[test]
fn vmess_uot_identity_and_packet_permission_follow_the_effective_network() {
    let mut node = Node::from_share_link(VMESS_GOLDEN_LINK).unwrap();
    let legacy = node.id;
    node.vmess_mut().unwrap().network = Some("tcp".into());
    assert_eq!(node.derive_id(), legacy);
    assert!(!node.supports_tunneled_udp());
    let config = node.vmess_mut().unwrap();
    config.udp_over_tcp = true;
    assert!(!config.udp_enabled());
    let restricted = node.derive_id();
    assert_ne!(restricted, legacy);
    node.vmess_mut().unwrap().network = None;
    let enabled = node.derive_id();
    assert_ne!(enabled, legacy);
    assert_ne!(enabled, restricted);
    for network in ["udp", "tcp,udp", " UDP , TCP "] {
        node.vmess_mut().unwrap().network = Some(network.into());
        assert_eq!(node.derive_id(), enabled);
        assert!(node.supports_tunneled_udp());
    }
    node.tls_mut().unwrap().ech_enabled = true;
    assert!(!node.supports_tunneled_udp());
    node.tls_mut().unwrap().ech_enabled = false;
    node.transport_mut().unwrap().transport = "xhttp".into();
    assert!(!node.supports_tunneled_udp());

    use base64::Engine as _;
    let auth = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode("auto:00000000-0000-0000-0000-000000000001@example.com:443");
    let native_vmess =
        Node::from_share_link(&format!("vmess://{auth}?packetEncoding=native#vmess-nat")).unwrap();
    assert_eq!(
        native_vmess.vmess().unwrap().packet_encoding.as_deref(),
        Some("native")
    );
    assert!(native_vmess.vmess().unwrap().udp_enabled());
    assert!(native_vmess.supports_tunneled_udp());
    assert_ne!(native_vmess.derive_id(), legacy);

    let xudp_vmess =
        Node::from_share_link(&format!("vmess://{auth}?packetEncoding=xudp#vmess-xudp")).unwrap();
    assert_eq!(
        xudp_vmess.vmess().unwrap().packet_encoding.as_deref(),
        Some("xudp")
    );
    assert!(xudp_vmess.vmess().unwrap().udp_enabled());
    assert!(!xudp_vmess.supports_tunneled_udp());
    assert_ne!(xudp_vmess.derive_id(), native_vmess.derive_id());
}

#[test]
fn vmess_uot_flat_roundtrip_and_incompatible_field_warning() {
    use crate::diagnostic::{DiagnosticSources, SettingPath};
    use serde::de::DeserializeSeed;

    let mut node = Node::from_share_link(VMESS_GOLDEN_LINK).unwrap();
    assert!(
        serde_json::to_value(&node)
            .unwrap()
            .get("udp_over_tcp")
            .is_none()
    );
    node.vmess_mut().unwrap().udp_over_tcp = true;
    node.id = node.derive_id();
    let wire = serde_json::to_value(&node).unwrap();
    assert_eq!(wire["udp_over_tcp"], true);
    assert_eq!(serde_json::from_value::<Node>(wire).unwrap(), node);

    let mut socks = Node::from_share_link("socks5://example.com:1080").unwrap();
    socks.socks5_mut().unwrap().udp_over_tcp = true;
    socks.id = socks.derive_id();
    let wire = serde_json::to_value(&socks).unwrap();
    assert_eq!(serde_json::from_value::<Node>(wire).unwrap(), socks);

    let trojan = Node::from_share_link("trojan://secret@example.com:443").unwrap();
    let mut wire = serde_json::to_value(&trojan).unwrap();
    wire["udp_over_tcp"] = true.into();
    let mut diagnostics = Vec::new();
    let result = NodeSeed {
        diagnostics: &mut diagnostics,
        source: DiagnosticSources::new(None).root(),
        setting: SettingPath::new("outbounds"),
    }
    .deserialize(wire);
    assert!(result.is_err());
}

#[test]
fn test_protocol_identity_goldens() {
    let cases = [
        (
            "vless-ws",
            "vless://00000000-0000-4000-8000-000000000001@ws.example:443?type=ws&path=%2Fws#ws",
            "ff344bcb-482a-5b1d-b435-f75734608c61",
        ),
        (
            "ss",
            "ss://YWVzLTI1Ni1nY206cGFzcw@1.2.3.4:8388#ss",
            "e4a92538-53a2-5f83-85cd-b5d11f90361b",
        ),
        (
            "socks5",
            "socks5://user:pass@1.2.3.4:1080#socks5",
            "4257ffb1-f1ac-5838-b020-fe5c08dc99f8",
        ),
        (
            "trojan",
            "trojan://secret@example.com:443#trojan",
            "6b92dad3-62ea-5dcd-a71f-fd67105ccfe1",
        ),
        (
            "vmess",
            VMESS_GOLDEN_LINK,
            "263e811a-31e9-572f-bb87-66f1fc63ce98",
        ),
        (
            "hysteria2",
            "hysteria2://secret@example.com:443#hysteria2",
            "f622cf2a-ef2e-5777-abdb-d8c826d11f57",
        ),
        (
            "tuic",
            "tuic://00000000-0000-0000-0000-000000000001:pass@example.com:443#tuic",
            "e8751061-7db8-5d0d-b2e9-04af9ce55d02",
        ),
        (
            "anytls",
            "anytls://secret@example.com:443#anytls",
            "743d15b1-586a-5095-9e49-58c6f444f738",
        ),
    ];

    for (name, link, expected) in cases {
        let mut node = Node::from_share_link(link).unwrap();
        // Admission changed; the historical identity material and hashes did not.
        if let OutboundConfig::Tuic(config) = &mut node.outbound {
            config.uuid = Some("uuid".into());
        }
        assert_eq!(node.derive_id().to_string(), expected, "{name}");
        if let Some(quic) = node.quic_mut() {
            quic.disable_mtu_discovery = true;
            assert_eq!(node.derive_id().to_string(), expected, "{name}");
        }
    }
}

#[test]
fn test_identity_credential_split() {
    for p in ["socks5", "ss", "tuic"] {
        let base =
            Node::from_share_link(&format!("{p}://00000000-0000-0000-0000-000000000001:c@h"))
                .unwrap();
        let [left, right] = [("a|b", "c"), ("a", "b|c")].map(|(first, second)| {
            let mut node = base.clone();
            let (credential, password) = match &mut node.outbound {
                OutboundConfig::Socks5(config) => (&mut config.username, &mut config.password),
                OutboundConfig::Shadowsocks(config) => {
                    (&mut config.encryption, &mut config.password)
                }
                OutboundConfig::Tuic(config) => (&mut config.uuid, &mut config.password),
                _ => unreachable!(),
            };
            *credential = Some(first.into());
            *password = Some(second.into());
            node.derive_id()
        });
        assert_ne!(left, right);
    }
}

#[test]
fn test_identity_vless_credential_arity() {
    let mut left =
        Node::from_share_link("vless://00000000-0000-0000-0000-000000000001@example.com:443")
            .unwrap();
    let mut right = left.clone();
    left.vless_mut().unwrap().uuid = Some("b".into());
    left.vless_mut().unwrap().encryption = Some("a".into());
    right.vless_mut().unwrap().uuid = Some("a|b".into());
    assert_ne!(left.derive_id(), right.derive_id());
}

#[test]
fn test_identity_dial_shape_split() {
    let mut left = Node::from_share_link(
        "vless://00000000-0000-0000-0000-000000000001@example.com:443?type=ws&sni=a%7Cws&path=%2Fp",
    )
    .unwrap();
    let mut right = Node::from_share_link(
        "vless://00000000-0000-0000-0000-000000000001@example.com:443?type=ws&sni=a&path=ws%7C%2Fp",
    )
    .unwrap();
    left.vless_mut().unwrap().uuid = Some("uuid".into());
    right.vless_mut().unwrap().uuid = Some("uuid".into());
    assert_ne!(left.derive_id(), right.derive_id());
}

#[test]
fn test_identity_effective_host_split() {
    let mut node = Node::from_share_link("socks5://a:b@h:443").unwrap();
    let plain_id = node.derive_id();
    node.host = "h|1080".into();
    assert!(node.identity_material().contains(r"|h\|1080|"));
    assert_ne!(node.derive_id(), plain_id);
}

#[test]
fn test_identity_vless_layout_control() {
    let mut encrypted = Node::from_share_link(
        "vless://00000000-0000-0000-0000-000000000001@example.com:443?sni=tcp",
    )
    .unwrap();
    let mut xudp = Node::from_share_link(
        "vless://00000000-0000-0000-0000-000000000001@example.com:443?packetEncoding=xudp&sni=b",
    )
    .unwrap();
    encrypted.vless_mut().unwrap().uuid = Some("b".into());
    encrypted.vless_mut().unwrap().encryption = Some("a".into());
    xudp.vless_mut().unwrap().uuid = Some("a".into());
    assert_ne!(encrypted.derive_id(), xudp.derive_id());
}

#[test]
fn test_identity_escape_mutation_check() {
    let left = [r"|\", ""].map(identity_field).join("|");
    let right = [r"\", "|"].map(identity_field).join("|");
    assert_ne!(left, right);
}

#[test]
fn test_vless_identity_uses_canonical_effective_settings() {
    let off = Node::from_share_link("vless://00000000-0000-0000-0000-000000000001@example.com:443")
        .unwrap();
    let no_pools = Node::from_share_link(
        "vless://00000000-0000-0000-0000-000000000001@example.com:443?mux=xray&concurrency=-1&xudpConcurrency=-1&xudpProxyUDP443=allow",
    )
    .unwrap();
    assert_ne!(off.id, no_pools.id);
    let mut spaced_none = off.clone();
    spaced_none.vless_mut().unwrap().encryption = Some(" none ".into());
    assert_eq!(off.id, spaced_none.derive_id());

    let defaults = Node::from_share_link(
        "vless://00000000-0000-0000-0000-000000000001@example.com:443?mux=xray",
    )
    .unwrap();
    let explicit = Node::from_share_link(
        "vless://00000000-0000-0000-0000-000000000001@example.com:443?mux=xray&concurrency=8&xudpConcurrency=0",
    )
    .unwrap();
    assert_eq!(defaults.id, explicit.id);

    let pooled_auto = Node::from_share_link(
        "vless://00000000-0000-0000-0000-000000000001@example.com:443?mux=xray&xudpConcurrency=8&xudpProxyUDP443=allow",
    )
    .unwrap();
    let pooled_unused_encoding = Node::from_share_link(
        "vless://00000000-0000-0000-0000-000000000001@example.com:443?packetEncoding=uot-v2&mux=xray&xudpConcurrency=8&xudpProxyUDP443=allow",
    )
    .unwrap();
    assert_eq!(pooled_auto.id, pooled_unused_encoding.id);
}

#[test]
fn test_vless_tls_identity_matches_effective_transport() {
    const LINK: &str = "vless://00000000-0000-0000-0000-000000000001@example.com:443";
    let tls = Node::from_share_link(LINK).unwrap();
    let plain = Node::from_share_link(&format!("{LINK}?security=none")).unwrap();
    assert_ne!(tls.id, plain.id);
    for (query, expected) in [("security=tls&tls=1", tls.id), ("tls=0", plain.id)] {
        assert_eq!(
            Node::from_share_link(&format!("{LINK}?{query}"))
                .unwrap()
                .id,
            expected
        );
    }
    crate::Config {
        outbounds: vec![
            crate::OutboundItem::Node(Box::new(tls)),
            crate::OutboundItem::Node(Box::new(plain)),
        ],
        ..Default::default()
    }
    .validate()
    .unwrap();

    let reality = Node::from_share_link(&format!("{LINK}?security=reality&pbk=AAA")).unwrap();
    let mut equivalent = reality.clone();
    equivalent.tls_mut().unwrap().enabled = false;
    equivalent.validate().unwrap();
    assert_eq!(reality.id, equivalent.derive_id());
}

/// The addressed UoT v2 / H2MUX PacketAddr dial shapes replaced the
/// connected ones on the wire, so their IDs must not alias the native
/// node or each other, and disabling UDP drops the UDP shape from identity.
#[test]
fn test_vless_addressed_udp_shapes_have_their_own_identities() {
    const LINK: &str = "vless://00000000-0000-0000-0000-000000000001@example.com:443";
    let id = |query: &str| {
        Node::from_share_link(&format!("{LINK}?{query}"))
            .unwrap()
            .id
    };
    let (native, uot, h2) = (
        id("packetEncoding=none"),
        id("packetEncoding=uot-v2"),
        id("mux=h2mux"),
    );
    assert_ne!(uot, native);
    assert_ne!(h2, native);
    assert_ne!(uot, h2);
    assert_ne!(id("mux=h2mux&udp=0"), h2);
}

#[test]
fn test_vless_packet_disable_identity_is_effective() {
    let enabled = Node::from_share_link(
        "vless://00000000-0000-0000-0000-000000000001@example.com:443?packetEncoding=none",
    )
    .unwrap();
    let disabled = Node::from_share_link(
        "vless://00000000-0000-0000-0000-000000000001@example.com:443?packetEncoding=none&udp=0",
    )
    .unwrap();
    let mut equivalent = disabled.clone();
    equivalent.vless_mut().unwrap().network = Some(" TCP ".into());
    assert_ne!(enabled.id, disabled.id);
    assert_eq!(disabled.id, equivalent.derive_id());
    for network in ["udp", " TCP, UDP "] {
        let mut equivalent = enabled.clone();
        equivalent.vless_mut().unwrap().network = Some(network.into());
        assert_eq!(enabled.id, equivalent.derive_id());
    }

    let disabled_xudp = Node::from_share_link(
        "vless://00000000-0000-0000-0000-000000000001@example.com:443?packetEncoding=xudp&udp=0",
    )
    .unwrap();
    assert_eq!(disabled.id, disabled_xudp.id);
}

#[test]
fn test_derive_id_is_content_derived() {
    let node = Node::from_share_link("trojan://secret@example.com:443#one").unwrap();
    // Same content, different name → same ID.
    let mut renamed = node.clone();
    renamed.name = "two".into();
    assert_eq!(node.derive_id(), renamed.derive_id());
    assert_eq!(node.id, node.derive_id());

    // Credential or endpoint change → different ID.
    let mut other_pw = node.clone();
    other_pw.trojan_mut().unwrap().password = Some("other".into());
    assert_ne!(node.derive_id(), other_pw.derive_id());
    let mut other_port = node.clone();
    other_port.port = 8443;
    assert_ne!(node.derive_id(), other_port.derive_id());
    // Dial shape participates: same server behind a different SNI or
    // transport is a different endpoint (CDN fronting).
    let mut other_sni = node.clone();
    other_sni.tls_mut().unwrap().sni = Some("cdn.example".into());
    assert_ne!(node.derive_id(), other_sni.derive_id());
    let mut other_transport = node.clone();
    other_transport.transport_mut().unwrap().transport = "ws".into();
    assert_ne!(node.derive_id(), other_transport.derive_id());
    // Validation and tuning knobs do not participate.
    let mut other_insecure = node.clone();
    other_insecure.tls_mut().unwrap().skip_cert_verify = true;
    assert_eq!(node.derive_id(), other_insecure.derive_id());
}

fn ws_candidate(headers: &[(&str, &str)]) -> Node {
    let mut node = Node::from_share_link(
        "vless://00000000-0000-4000-8000-000000000001@ws.example:443?type=ws&path=%2Fws#ws",
    )
    .unwrap();
    let transport = node.transport_mut().unwrap();
    for (name, value) in headers {
        transport.ws_headers.insert((*name).into(), (*value).into());
    }
    node
}

fn ws_normalized(headers: &[(&str, &str)]) -> Node {
    let mut node = ws_candidate(headers);
    node.normalize_stream_transport().unwrap();
    node.validate_protocol().unwrap();
    node
}

#[test]
fn test_ws_headers_participate_in_identity() {
    let plain = ws_normalized(&[]);
    let with_ua = ws_normalized(&[("User-Agent", "Mozilla/5.0")]);
    assert_eq!(
        with_ua.transport().unwrap().ws_headers["user-agent"],
        "Mozilla/5.0"
    );
    assert_ne!(plain.derive_id(), with_ua.derive_id());

    // Names are case-insensitive: equal-value aliases collapse and do not
    // change identity; differing values conflict.
    assert_eq!(
        ws_normalized(&[("user-agent", "Mozilla/5.0"), ("User-Agent", "Mozilla/5.0")]).derive_id(),
        with_ua.derive_id()
    );
    assert_ne!(
        ws_normalized(&[("user-agent", "curl/8")]).derive_id(),
        with_ua.derive_id()
    );
    let mut conflicting = ws_candidate(&[("User-Agent", "one"), ("user-agent", "two")]);
    assert!(conflicting.normalize_stream_transport().is_err());
}

#[test]
fn test_ws_header_admission_bounds_and_reserved_names() {
    for (name, value) in [
        ("host", "cdn.example"),
        ("Connection", "keep-alive"),
        ("upgrade", "websocket"),
        ("sec-websocket-version", "13"),
        ("sec-websocket-extensions", ""),
        ("sec-websocket-accept", ""),
        ("content-length", "0"),
        ("transfer-encoding", "chunked"),
        ("sec-websocket-key", "x"),
        ("sec-websocket-protocol", "v2ray"),
        ("bad name", "x"),
        ("x-test", "\r\n"),
        ("x-test", "\t"),
        ("x-test", "\0"),
        ("x-test", "\u{7f}"),
    ] {
        let mut candidate = ws_candidate(&[(name, value)]);
        assert!(
            candidate.normalize_stream_transport().is_err(),
            "{name} must be rejected"
        );
    }
    for name in ["origin", "cookie", "x-cdn-token"] {
        let mut candidate = ws_candidate(&[(name, "value")]);
        assert!(candidate.normalize_stream_transport().is_ok(), "{name}");
    }

    let mut noncanonical = ws_candidate(&[("User-Agent", "value")]);
    assert!(noncanonical.validate_protocol().is_err());
    noncanonical.normalize_stream_transport().unwrap();
    assert!(noncanonical.validate_protocol().is_ok());
    noncanonical.transport_mut().unwrap().ws_headers = (0..65)
        .map(|index| (format!("x-{index}"), "v".into()))
        .collect();
    assert!(noncanonical.validate_protocol().is_err());

    let mut grpc = ws_candidate(&[("user-agent", "Mozilla/5.0")]);
    let transport = grpc.transport_mut().unwrap();
    transport.transport = "grpc".into();
    transport.grpc_service = Some("service".into());
    assert!(grpc.normalize_stream_transport().is_err());
}

#[test]
fn test_tls_alpn_identity_is_ordered_and_framed() {
    let legacy = Node::from_share_link("anytls://secret@example.com:443#anytls").unwrap();
    assert_eq!(
        legacy.id.to_string(),
        "743d15b1-586a-5095-9e49-58c6f444f738"
    );

    let id_with = |protocols: &[&str]| {
        let mut node = legacy.clone();
        node.tls_mut().unwrap().alpn = protocols.iter().map(|value| (*value).into()).collect();
        node.validate_protocol().unwrap();
        node.derive_id()
    };
    assert_eq!(id_with(&[]), legacy.id);
    let ids = [
        id_with(&["h2"]),
        id_with(&["h2", "http/1.1"]),
        id_with(&["http/1.1", "h2"]),
        id_with(&["a,b", "c"]),
        id_with(&["a", "b,c"]),
    ];
    assert_eq!(
        ids.iter()
            .copied()
            .collect::<std::collections::HashSet<_>>()
            .len(),
        ids.len()
    );
    assert!(ids.iter().all(|id| *id != legacy.id));

    let mut explicit = legacy.clone();
    explicit.anytls_mut().unwrap().password = Some("p".into());
    explicit.tls_mut().unwrap().alpn = vec!["X||tcp||||||||".into()];
    let mut embedded = legacy;
    embedded.anytls_mut().unwrap().password = Some("p||tcp|||||||||tls-alpn:1:14:X".into());
    assert_ne!(explicit.derive_id(), embedded.derive_id());
}

#[test]
fn test_tls_alpn_validation_boundaries_and_context() {
    for protocol in [String::new(), "x".repeat(256), "é".repeat(128)] {
        let tls = TlsOptions {
            alpn: vec![protocol],
            ..Default::default()
        };
        assert!(tls.validate_alpn().is_err());
    }

    let mut tls = TlsOptions {
        alpn: vec!["x".repeat(255); 255],
        ..Default::default()
    };
    tls.alpn.push("x".repeat(252));
    assert!(tls.validate_alpn().is_ok());
    tls.alpn.push("x".into());
    assert!(tls.validate_alpn().is_err());

    let mut raw = Node::from_share_link("trojan://secret@example.com:443").unwrap();
    raw.transport_mut().unwrap().transport.clear();
    raw.tls_mut().unwrap().alpn = vec!["h2".into()];
    assert!(raw.validate_protocol().is_ok());

    let mut disabled = Node::from_share_link("trojan://secret@example.com:443").unwrap();
    disabled.tls_mut().unwrap().enabled = false;
    disabled.tls_mut().unwrap().alpn = vec!["h2".into()];

    let mut wrapped =
        Node::from_share_link("trojan://secret@example.com:443?type=ws&path=%2Fproxy").unwrap();
    wrapped.tls_mut().unwrap().alpn = vec!["h2".into()];

    let mut reality =
        Node::from_share_link("vless://00000000-0000-0000-0000-000000000001@example.com:443?security=reality&pbk=public-key")
            .unwrap();
    reality.tls_mut().unwrap().alpn = vec!["h2".into()];

    let mut quic = Node::from_share_link("hysteria2://secret@example.com:443").unwrap();
    quic.tls_mut().unwrap().alpn = vec!["h3".into()];

    for node in [disabled, wrapped, reality, quic] {
        assert!(node.validate_protocol().is_err(), "{}", node.name);
    }
}

#[test]
fn test_validate_redacts_anytls_alpn_context_name() {
    let mut node = Node::from_share_link("anytls://secret@example.com:443#anytls").unwrap();
    assert!(node.validate().is_ok());

    const CANARY: &str = "node-name-canary-anytls";
    node.name = CANARY.into();
    let tls = node.tls_mut().unwrap();
    tls.enabled = false;
    tls.alpn = vec!["h2".into()];

    let error = node.validate().unwrap_err();
    let rendered = format!("{error} {error:?}");
    assert!(!rendered.contains(CANARY), "{rendered}");
}

#[test]
fn test_validate_redacts_vless_path_context_name() {
    let mut node =
        Node::from_share_link("vless://00000000-0000-0000-0000-000000000001@example.com:443#vless")
            .unwrap();
    assert!(node.validate().is_ok());

    const CANARY: &str = "node-name-canary-vless";
    node.name = CANARY.into();
    let vless = node.vless_mut().unwrap();
    vless.udp_encoding = VlessUdpEncoding::UotV2;
    vless.flow = Some("xtls-rprx-vision".into());
    vless.tls.enabled = true;

    let error = node.validate().unwrap_err();
    let rendered = format!("{error} {error:?}");
    assert!(!rendered.contains(CANARY), "{rendered}");
}

#[test]
fn ws_tls_server_name_handles_ipv6_literals() {
    let mut node = Node::from_share_link("trojan://password@edge.example:443?type=ws").unwrap();
    for (endpoint, ws_host, expected) in [
        ("edge.example", Some("2001:db8::1"), "2001:db8::1"),
        ("edge.example", Some("[::1]:8443"), "::1"),
        ("[2001:db8::1]", None, "2001:db8::1"),
        ("[not-ipv6]", None, "[not-ipv6]"),
    ] {
        node.host = endpoint.into();
        node.transport_mut().unwrap().ws_host = ws_host.map(str::to_owned);
        assert_eq!(node.tls_server_name(), expected, "{endpoint}, {ws_host:?}");
    }
}

#[test]
fn tunneled_udp_follows_the_exit_protocol_and_vless_path() {
    let link = |link: &str| Node::from_share_link(link).unwrap();
    let vless = |change: &dyn Fn(&mut VlessConfig)| {
        let mut node = link("vless://00000000-0000-0000-0000-000000000001@example.com:443");
        change(node.vless_mut().unwrap());
        node
    };
    let mut trojan_tcp = link("trojan://secret@example.com:443");
    trojan_tcp.trojan_mut().unwrap().network = Some("tcp".into());
    let cases = [
        (link("trojan://secret@example.com:443"), true),
        (
            link("trojan://secret@example.com:443?type=ws&path=%2Fws"),
            true,
        ),
        (
            link("trojan://secret@127.0.0.1:443?ech=1&type=ws&host=a.example"),
            false,
        ),
        (trojan_tcp, false),
        (
            link("trojan://secret@example.com:443?type=xhttp&path=%2Fx"),
            false,
        ),
        (vless(&|_| {}), true),
        (vless(&|v| v.udp_encoding = VlessUdpEncoding::Native), true),
        (vless(&|v| v.udp_encoding = VlessUdpEncoding::Xudp), false),
        (vless(&|v| v.udp_encoding = VlessUdpEncoding::UotV2), false),
        (vless(&|v| v.network = Some("tcp".into())), false),
        (
            vless(&|v| v.multiplex = VlessMultiplex::H2 { padding: false }),
            false,
        ),
        (
            vless(&|v| v.multiplex = VlessMultiplex::xray(8, 0, Udp443Policy::Allow)),
            false,
        ),
        (
            vless(&|v| v.multiplex = VlessMultiplex::xray(-1, 0, Udp443Policy::Reject)),
            false,
        ),
        (vless(&|v| v.flow = Some("xtls-rprx-vision".into())), false),
        (link("socks5://example.com:1080"), false),
        (link("ss://YWVzLTEyOC1nY206cGFzcw@example.com:8388"), false),
        (link("hysteria2://auth@example.com:443"), false),
    ];
    for (node, expected) in cases {
        assert_eq!(
            node.supports_tunneled_udp(),
            expected,
            "{:?}",
            node.outbound
        );
    }
}

#[test]
fn uses_tls_covers_quic_tls_reality_plaintext_and_non_tls() {
    let link = |uri: &str| Node::from_share_link(uri).unwrap();
    for uri in [
        "hysteria2://secret@example.com:443",
        "tuic://00000000-0000-0000-0000-000000000001:pass@example.com:443",
        "trojan://secret@example.com:443",
        "anytls://secret@example.com:443",
        "vless://00000000-0000-0000-0000-000000000001@example.com:443",
        "vless://00000000-0000-0000-0000-000000000001@example.com:443?type=xhttp&security=tls",
        VMESS_GOLDEN_LINK,
    ] {
        let mut node = link(uri);
        assert!(node.uses_tls(), "{uri}");
        if node.quic().is_some() {
            assert!(!node.tls().unwrap().enabled);
            node.tls_mut().unwrap().enabled = true;
            assert!(node.uses_tls(), "{uri} with tls=true");
        }
    }

    let mut flat_anytls = link("anytls://secret@example.com:443");
    flat_anytls.tls_mut().unwrap().enabled = false;
    assert!(flat_anytls.uses_tls());

    for uri in [
        "vless://00000000-0000-0000-0000-000000000001@example.com:443?security=none",
        "vless://00000000-0000-0000-0000-000000000001@example.com:443?type=xhttp&security=none",
    ] {
        let mut plain = link(uri);
        assert!(!plain.uses_tls(), "{uri}");
        plain.tls_mut().unwrap().alpn = vec!["h2".into()];
        assert!(!plain.uses_tls(), "{uri} with alpn");
    }

    let mut plain_vmess = link(VMESS_GOLDEN_LINK);
    plain_vmess.tls_mut().unwrap().enabled = false;
    assert!(!plain_vmess.uses_tls());
    plain_vmess.tls_mut().unwrap().alpn = vec!["h2".into()];
    assert!(!plain_vmess.uses_tls());

    for uri in [
        "vless://00000000-0000-0000-0000-000000000001@example.com:443?security=reality&pbk=AAA",
        "trojan://secret@example.com:443?security=reality&pbk=AAA",
    ] {
        let mut reality = link(uri);
        assert!(reality.tls().unwrap().enabled);
        assert!(!reality.uses_tls(), "{uri} with tls=true");
        reality.tls_mut().unwrap().enabled = false;
        assert!(!reality.uses_tls(), "{uri} with tls=false");
    }

    for non_tls in [
        link("ss://YWVzLTEyOC1nY206cGFzcw@example.com:8388"),
        link("socks5://example.com:1080"),
        crate::Config::builtin_direct_node(),
        crate::Config::builtin_block_node(),
        Node::chain("via", vec!["a".into(), "b".into()]),
    ] {
        assert!(!non_tls.uses_tls(), "{:?}", non_tls.protocol());
    }
}

#[test]
fn test_is_valid_obfs_host() {
    assert!(is_valid_obfs_host("example.com"));
    assert!(is_valid_obfs_host("1.2.3.4"));
    assert!(is_valid_obfs_host("[::1]"));
    assert!(is_valid_obfs_host(&"a".repeat(253)));
    assert!(is_valid_obfs_host("例え.jp"));

    assert!(!is_valid_obfs_host(""));
    assert!(!is_valid_obfs_host(&"a".repeat(254)));
    for bad in ["a b", "a\tb", "a\rb", "a\nb", "a\0b", "a\x7fb", "a\u{1f}b"] {
        assert!(!is_valid_obfs_host(bad), "{bad:?} must be rejected");
    }
}

#[test]
fn ech_validation_enforces_tls_and_structural_list_rules() {
    const VALID_ECH: &str = "ABb+DQASAQAgAAKquwAEAAEAASABYQAA";

    let plain_vless = Node::from_share_link(
        "vless://00000000-0000-0000-0000-000000000001@example.com:443?security=none",
    )
    .unwrap();
    let mut plain_vmess = Node::from_share_link(VMESS_GOLDEN_LINK).unwrap();
    plain_vmess.tls_mut().unwrap().enabled = false;
    let plain_xhttp = Node::from_share_link(
        "vless://00000000-0000-0000-0000-000000000001@example.com:443?type=xhttp&security=none",
    )
    .unwrap();

    let mutators: [fn(&mut TlsOptions); 3] = [
        |tls| tls.ech_enabled = true,
        |tls| tls.ech_config = Some(VALID_ECH.into()),
        |tls| tls.ech_config_path = Some("/etc/honk/ech.b64".into()),
    ];
    for base in [plain_vless, plain_vmess, plain_xhttp] {
        for apply in mutators {
            let mut node = base.clone();
            apply(node.tls_mut().unwrap());
            let error = node.validate_detailed().unwrap_err();
            assert_eq!(error.diagnostic.setting.to_string(), "nodes.ech_config");
            assert_eq!(error.diagnostic.message, "ECH requires enabled TLS");
        }
    }

    for uri in [
        "trojan://secret@example.com:443",
        "hysteria2://secret@example.com:443",
        "vless://00000000-0000-0000-0000-000000000001@example.com:443?type=xhttp&security=tls",
    ] {
        let mut with_path = Node::from_share_link(uri).unwrap();
        with_path.tls_mut().unwrap().ech_config_path = Some("/etc/honk/ech.b64".into());
        assert!(with_path.validate_detailed().is_ok(), "{uri}");

        let mut valid_inline = Node::from_share_link(uri).unwrap();
        valid_inline.tls_mut().unwrap().ech_config = Some(VALID_ECH.into());
        assert!(valid_inline.validate_detailed().is_ok(), "{uri}");

        for bad in ["", "AA==", "not-base64!"] {
            let mut invalid_inline = Node::from_share_link(uri).unwrap();
            invalid_inline.tls_mut().unwrap().ech_config = Some(bad.into());
            let error = invalid_inline.validate_detailed().unwrap_err();
            assert_eq!(
                error.diagnostic.setting.to_string(),
                "nodes.ech_config",
                "{uri}: {bad}"
            );
        }
    }

    let mut flat_anytls = Node::from_share_link("anytls://secret@example.com:443").unwrap();
    flat_anytls.tls_mut().unwrap().enabled = false;
    flat_anytls.tls_mut().unwrap().ech_enabled = true;
    flat_anytls.tls_mut().unwrap().ech_config_path = Some("/etc/honk/ech.b64".into());
    assert!(flat_anytls.validate_detailed().is_ok());
    flat_anytls.tls_mut().unwrap().ech_config = Some(VALID_ECH.into());
    assert!(flat_anytls.validate_detailed().is_ok());
    flat_anytls.tls_mut().unwrap().ech_config = Some("AA==".into());
    let error = flat_anytls.validate_detailed().unwrap_err();
    assert_eq!(error.diagnostic.setting.to_string(), "nodes.ech_config");

    let mut reality = Node::from_share_link(
        "vless://00000000-0000-0000-0000-000000000001@example.com:443?security=reality&pbk=AAA",
    )
    .unwrap();
    reality.tls_mut().unwrap().enabled = false;
    reality.tls_mut().unwrap().ech_enabled = true;
    assert!(reality.validate_detailed().is_ok());
    reality.tls_mut().unwrap().ech_config = Some("AA==".into());
    assert!(reality.validate_detailed().is_err());
}

#[test]
fn test_snell_obfs_validation() {
    let base_config = SnellConfig {
        psk: Some("secret".to_string()),
        version: Some(4),
        ..Default::default()
    };

    let base_node = |config: SnellConfig| Node {
        name: "snell-node".to_string(),
        address: "1.2.3.4:8388".to_string(),
        host: "1.2.3.4".to_string(),
        port: 8388,
        outbound: OutboundConfig::Snell(config),
        ..Default::default()
    };

    for mode in ["http", "tls"] {
        let mut cfg = base_config.clone();
        cfg.obfs = Some(mode.to_string());
        assert!(base_node(cfg.clone()).validate_detailed().is_ok());

        cfg.obfs_host = Some("bing.com".to_string());
        assert!(base_node(cfg.clone()).validate_detailed().is_ok());

        cfg.version = Some(3);
        assert!(base_node(cfg.clone()).validate_detailed().is_ok());

        cfg.version = Some(5);
        assert!(base_node(cfg).validate_detailed().is_ok());
    }

    {
        let mut cfg = base_config.clone();
        cfg.obfs = Some("socks".to_string());
        let err = base_node(cfg).validate_detailed().unwrap_err();
        assert_eq!(err.diagnostic.setting.to_string(), "nodes.snell_obfs");
    }

    // Obfs with effective version 6 rejected
    {
        let mut cfg = base_config.clone();
        cfg.version = Some(6);
        cfg.obfs = Some("http".to_string());
        let err = base_node(cfg).validate_detailed().unwrap_err();
        assert_eq!(err.diagnostic.setting.to_string(), "nodes.snell_obfs");
        assert_eq!(
            err.diagnostic.message,
            "snell: obfs is not supported by snell v6"
        );
    }

    {
        let mut cfg = base_config.clone();
        cfg.obfs = None;
        cfg.obfs_host = Some("bing.com".to_string());
        let err = base_node(cfg).validate_detailed().unwrap_err();
        assert_eq!(err.diagnostic.setting.to_string(), "nodes.snell_obfs_host");
        assert_eq!(err.diagnostic.message, "snell: obfs_host requires obfs");
    }

    for bad_host in ["", "bing .com", "a\nb", &"a".repeat(254)] {
        let mut cfg = base_config.clone();
        cfg.obfs = Some("http".to_string());
        cfg.obfs_host = Some(bad_host.to_string());
        let err = base_node(cfg).validate_detailed().unwrap_err();
        assert_eq!(err.diagnostic.setting.to_string(), "nodes.snell_obfs_host");
        assert_eq!(err.diagnostic.message, "snell: invalid obfs host");
    }
}

#[test]
fn test_snell_obfs_identity_and_wire_roundtrip() {
    let mut node1 = Node {
        name: "snell-1".to_string(),
        address: "1.2.3.4:8388".to_string(),
        host: "1.2.3.4".to_string(),
        port: 8388,
        outbound: OutboundConfig::Snell(SnellConfig {
            psk: Some("secret".to_string()),
            version: Some(4),
            ..Default::default()
        }),
        ..Default::default()
    };
    node1.id = node1.derive_id();

    let mut node2 = node1.clone();
    if let OutboundConfig::Snell(cfg) = &mut node2.outbound {
        cfg.obfs = Some("tls".to_string());
        cfg.obfs_host = Some("example.com".to_string());
    }
    node2.id = node2.derive_id();

    // obfs changes the dial shape, so the same server and PSK with and without it are distinct nodes.
    assert_ne!(node1.id, node2.id);
    let mut node3 = node2.clone();
    if let OutboundConfig::Snell(cfg) = &mut node3.outbound {
        cfg.obfs_host = Some("example.org".to_string());
    }
    assert_ne!(node2.id, node3.derive_id());
    assert_eq!(
        node1.outbound.credential_fingerprint(),
        node2.outbound.credential_fingerprint()
    );

    let serialized = serde_json::to_string(&node2).unwrap();
    assert!(serialized.contains("\"obfs_opts\":{\"mode\":\"tls\",\"host\":\"example.com\"}"));

    let deserialized: Node = serde_json::from_str(&serialized).unwrap();
    assert_eq!(deserialized.snell().unwrap().obfs.as_deref(), Some("tls"));
    assert_eq!(
        deserialized.snell().unwrap().obfs_host.as_deref(),
        Some("example.com")
    );
}

#[test]
fn test_snell_cipher_userkey_and_obfs_uri_validation_and_roundtrip() {
    let mut cfg = SnellConfig {
        psk: Some("secret".to_string()),
        version: Some(3),
        cipher: Some("aes-256-gcm".to_string()),
        userkey: Some("alice-key".to_string()),
        obfs: Some("http".to_string()),
        obfs_uri: Some("/api/v1/upload".to_string()),
        ..Default::default()
    };
    let make = |c: SnellConfig| Node {
        name: "snell-v3".into(),
        host: "127.0.0.1".into(),
        address: "127.0.0.1:8388".into(),
        port: 8388,
        outbound: OutboundConfig::Snell(c),
        ..Default::default()
    };
    let n1 = make(cfg.clone());
    n1.validate().unwrap();
    let wire = serde_json::to_string(&n1).unwrap();
    assert!(wire.contains("\"cipher\":\"aes-256-gcm\""));
    assert!(wire.contains("\"userkey\":\"alice-key\""));
    assert!(wire.contains("\"uri\":\"/api/v1/upload\""));
    let roundtrip: Node = serde_json::from_str(&wire).unwrap();
    assert_eq!(roundtrip.snell(), n1.snell());
    assert_eq!(roundtrip.derive_id(), n1.derive_id());

    // cipher requires v3
    let mut bad = cfg.clone();
    bad.version = Some(4);
    assert!(make(bad).validate().is_err());

    // obfs_uri requires obfs=http
    let mut bad_uri = cfg.clone();
    bad_uri.obfs = Some("tls".into());
    assert!(make(bad_uri).validate().is_err());
    cfg.obfs_uri = Some("relative/path".into());
    assert!(make(cfg).validate().is_err());
}

#[test]
fn test_shadowsocks_simple_obfs_and_network() {
    let mut node1 = Node::from_share_link(
        "ss://YWVzLTI1Ni1nY206cGFzcw@1.2.3.4:8388?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.com#ss1",
    )
    .unwrap();
    let node2 = Node::from_share_link(
        "ss://YWVzLTI1Ni1nY206cGFzcw@1.2.3.4:8388?plugin=simple-obfs%3Bmode%3Dhttp%3Bhost%3Dexample.com&udp=0#ss2",
    )
    .unwrap();
    assert_eq!(node1.id, node2.id);
    assert_eq!(node2.network(), Some("tcp"));
    assert_eq!(
        node2.shadowsocks().unwrap().simple_obfs().unwrap(),
        Some(SimpleObfsConfig {
            mode: SimpleObfsMode::Http,
            host: Some("example.com".to_string()),
        })
    );

    // Changing obfs host or mode yields a distinct node identity without mutating credentials.
    let node3 = Node::from_share_link(
        "ss://YWVzLTI1Ni1nY206cGFzcw@1.2.3.4:8388?plugin=obfs%3Bobfs%3Dtls%3Bobfs-host%3Dother.example#ss3",
    )
    .unwrap();
    assert_ne!(node1.id, node3.id);

    // Malformed simple-obfs options fail validation, while unsupported plugins stay metadata.
    node1.shadowsocks_mut().unwrap().plugin_opts = Some("obfs=invalid".into());
    assert!(node1.validate().is_err());

    let mut orphan =
        Node::from_share_link("ss://YWVzLTI1Ni1nY206cGFzcw@1.2.3.4:8388#plain").unwrap();
    orphan.shadowsocks_mut().unwrap().plugin_opts = Some("obfs=http".into());
    assert!(orphan.validate().is_err());

    let serialized = serde_json::to_string(&node2).unwrap();
    let deserialized: Node = serde_json::from_str(&serialized).unwrap();
    assert_eq!(deserialized.network(), Some("tcp"));
    assert_eq!(deserialized.shadowsocks(), node2.shadowsocks());
}

#[test]
fn test_hysteria2_hop_interval_max_validation_and_roundtrip() {
    let mut node = Node::from_share_link(
        "hysteria2://pass@example.com:443/?mport=20000-20010&mhop=10-30#hy2-range",
    )
    .unwrap();
    let hy2 = node.hysteria2().unwrap();
    assert_eq!(hy2.hop_interval, Some(10));
    assert_eq!(hy2.hop_interval_max, Some(30));

    let serialized = serde_json::to_string(&node).unwrap();
    assert!(serialized.contains("\"hop_interval_max\":30"));
    let roundtrip: Node = serde_json::from_str(&serialized).unwrap();
    assert_eq!(roundtrip.hysteria2(), node.hysteria2());

    node.hysteria2_mut().unwrap().hop_interval_max = Some(5);
    assert!(node.validate().is_err());
}

#[test]
fn test_tuic_and_anytls_parity_fields_roundtrip_and_validate() {
    let mut tuic_node = Node::from_share_link(
        "tuic://11111111-1111-4111-8111-111111111111:secret@example.com:443?udp-relay-mode=quic&zero-rtt=1&heartbeat=15#tuic",
    )
    .unwrap();
    tuic_node.validate().unwrap();
    let wire = serde_json::to_string(&tuic_node).unwrap();
    assert!(wire.contains("\"udp_relay_mode\":\"quic\""));
    assert!(wire.contains("\"zero_rtt_handshake\":true"));
    assert!(wire.contains("\"heartbeat\":15"));
    let roundtrip: Node = serde_json::from_str(&wire).unwrap();
    assert_eq!(roundtrip.tuic(), tuic_node.tuic());
    assert_eq!(roundtrip.derive_id(), tuic_node.derive_id());

    tuic_node.tuic_mut().unwrap().heartbeat_interval = Some(0);
    assert!(tuic_node.validate().is_err());

    let mut anytls_node = Node::from_share_link(
        "anytls://secret@example.com:443?disable-reuse=1&padding-scheme=stop%3D2%0A0%3D30-30#anytls",
    )
    .unwrap();
    anytls_node.validate().unwrap();
    let wire = serde_json::to_string(&anytls_node).unwrap();
    assert!(wire.contains("\"disable_reuse\":true"));
    assert!(wire.contains("\"padding_scheme\":\"stop=2\\n0=30-30\""));
    let roundtrip: Node = serde_json::from_str(&wire).unwrap();
    assert_eq!(roundtrip.anytls(), anytls_node.anytls());

    anytls_node.anytls_mut().unwrap().padding_scheme = Some("0=30-30".into());
    assert!(anytls_node.validate().is_err());

    anytls_node.anytls_mut().unwrap().padding_scheme =
        Some("stop = -1\r\n 0 = 10-20 \r\n 1 = 30-30 , c \r\n".into());
    anytls_node.validate().unwrap();

    for invalid in [
        "stop=-2\n0=30-30",
        "stop=4294967296\n0=30-30",
        "stop=1\n 0 = c , 30-30",
    ] {
        anytls_node.anytls_mut().unwrap().padding_scheme = Some(invalid.into());
        assert!(anytls_node.validate().is_err(), "{invalid}");
    }
}

#[test]
fn test_shadowtls_and_ss_plugin_validation_and_wire_roundtrip() {
    let mut node = Node {
        name: "st".into(),
        address: "example.com:443".into(),
        host: "example.com".into(),
        port: 443,
        outbound: OutboundConfig::ShadowTls(crate::node::ShadowTlsConfig {
            version: Some(3),
            password: Some("secret".into()),
            tls: crate::node::TlsOptions {
                enabled: true,
                sni: Some("decoy.example".into()),
                ..Default::default()
            },
            strict_mode: true,
        }),
        ..Default::default()
    };
    node.validate().unwrap();
    let wire = serde_json::to_string(&node).unwrap();
    assert!(wire.contains("\"version\":3"));
    assert!(wire.contains("\"strict_mode\":true"));
    let roundtrip: Node = serde_json::from_str(&wire).unwrap();
    assert_eq!(roundtrip.shadow_tls(), node.shadow_tls());
    assert_eq!(roundtrip.derive_id(), node.derive_id());

    node.shadow_tls_mut().unwrap().version = Some(2);
    assert!(node.validate().is_err());
    node.shadow_tls_mut().unwrap().version = Some(3);
    node.shadow_tls_mut().unwrap().password = Some("  ".into());
    assert!(node.validate().is_err());

    let mut ss = Node {
        name: "ss-st".into(),
        address: "example.com:443".into(),
        host: "example.com".into(),
        port: 443,
        outbound: OutboundConfig::Shadowsocks(crate::node::ShadowsocksConfig {
            encryption: Some("aes-128-gcm".into()),
            password: Some("pw".into()),
            plugin: Some("shadow-tls".into()),
            plugin_opts: Some("version=3;password=secret;host=decoy.example".into()),
            ..Default::default()
        }),
        ..Default::default()
    };
    ss.validate().unwrap();
    ss.shadowsocks_mut().unwrap().tls.enabled = true;
    assert!(ss.validate().is_err());
}

#[test]
fn test_naive_udp_over_tcp_wire_roundtrip_share_link_and_derive_id() {
    let mut node = Node {
        name: "naive-uot".into(),
        address: "example.com:443".into(),
        host: "example.com".into(),
        port: 443,
        outbound: OutboundConfig::Naive(crate::node::NaiveConfig {
            username: Some("u".into()),
            password: Some("p".into()),
            udp_over_tcp: true,
            tls: crate::node::TlsOptions {
                enabled: true,
                sni: Some("example.com".into()),
                ..Default::default()
            },
            ..Default::default()
        }),
        ..Default::default()
    };
    node.normalize_stream_transport().unwrap();
    node.validate().unwrap();
    let uot_id = node.derive_id();
    let wire = serde_json::to_string(&node).unwrap();
    assert!(wire.contains("\"udp_over_tcp\":true"));
    let roundtrip: Node = serde_json::from_str(&wire).unwrap();
    assert_eq!(roundtrip.derive_id(), uot_id);
    assert!(roundtrip.naive().unwrap().udp_over_tcp);

    let mut tcp_only = node.clone();
    tcp_only.naive_mut().unwrap().udp_over_tcp = false;
    assert_ne!(tcp_only.derive_id(), uot_id);
    assert!(
        !serde_json::to_string(&tcp_only)
            .unwrap()
            .contains("udp_over_tcp")
    );

    let parsed = Node::from_share_link_with_detailed_diagnostics(
        "naive+https://u:p@example.com:443?udp_over_tcp=1#naive-link",
        &mut Vec::new(),
    )
    .unwrap();
    assert!(parsed.naive().unwrap().udp_over_tcp);
}

#[test]
fn test_snell_quic_proxy_pq_groups_and_quic_transport_validation() {
    let mut snell = Node {
        name: "snell-qp".into(),
        address: "example.com:443".into(),
        host: "example.com".into(),
        port: 443,
        outbound: OutboundConfig::Snell(crate::node::SnellConfig {
            psk: Some("secret".into()),
            version: Some(5),
            quic_proxy: true,
            ..Default::default()
        }),
        ..Default::default()
    };
    snell.validate().unwrap();
    let qp_id = snell.derive_id();
    let wire = serde_json::to_string(&snell).unwrap();
    assert!(wire.contains("\"quic_proxy\":true"));
    let roundtrip: Node = serde_json::from_str(&wire).unwrap();
    assert_eq!(roundtrip.derive_id(), qp_id);
    assert!(roundtrip.snell().unwrap().quic_proxy);

    snell.snell_mut().unwrap().version = Some(4);
    assert!(snell.validate().is_err());

    let mut quic_trojan = Node {
        name: "trojan-quic".into(),
        address: "example.com:443".into(),
        host: "example.com".into(),
        port: 443,
        outbound: OutboundConfig::Trojan(crate::node::TrojanConfig {
            password: Some("pw".into()),
            transport: crate::node::StreamTransportOptions {
                transport: "quic".into(),
                ..Default::default()
            },
            tls: crate::node::TlsOptions {
                enabled: true,
                sni: Some("example.com".into()),
                key_exchange_groups: vec!["X25519MLKEM768".into(), "SecP256r1".into()],
                ..Default::default()
            },
            ..Default::default()
        }),
        ..Default::default()
    };
    quic_trojan.normalize_stream_transport().unwrap();
    quic_trojan.validate().unwrap();
    assert!(!quic_trojan.supports_tunneled_dial());
    let qid = quic_trojan.derive_id();
    let qwire = serde_json::to_string(&quic_trojan).unwrap();
    assert!(qwire.contains("\"key_exchange_groups\""));
    let qround: Node = serde_json::from_str(&qwire).unwrap();
    assert_eq!(qround.derive_id(), qid);

    quic_trojan.tls_mut().unwrap().key_exchange_groups = vec!["invalid-group".into()];
    assert!(quic_trojan.validate().is_err());

    let vision_hybrid = Node {
        name: "vless-vision-hybrid".into(),
        address: "example.com:443".into(),
        host: "example.com".into(),
        port: 443,
        outbound: OutboundConfig::Vless(crate::node::VlessConfig {
            uuid: Some("11111111-1111-4111-8111-111111111111".into()),
            flow: Some("xtls-rprx-vision".into()),
            tls: crate::node::TlsOptions {
                enabled: true,
                key_exchange_groups: vec!["X25519MLKEM768".into()],
                ..Default::default()
            },
            ..Default::default()
        }),
        ..Default::default()
    };
    assert!(vision_hybrid.validate().is_err());
}

#[test]
fn wireguard_validation_identity_and_wire_roundtrip() {
    let mut wg = Node {
        name: "wg-node".into(),
        address: "198.51.100.1:51820".into(),
        host: "198.51.100.1".into(),
        port: 51820,
        outbound: OutboundConfig::WireGuard(crate::node::WireGuardConfig {
            private_key: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()),
            public_key: Some("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into()),
            preshared_key: Some("AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into()),
            local_address: vec!["10.0.0.2/32".into(), "fd00::2/128".into()],
            mtu: Some(1420),
            reserved: Some([1, 2, 3]),
            persistent_keepalive: Some(25),
            network: Some("tcp,udp".into()),
        }),
        ..Default::default()
    };
    wg.validate().unwrap();
    assert!(!wg.supports_tunneled_dial());
    let id = wg.derive_id();
    let wire = serde_json::to_string(&wg).unwrap();
    assert!(wire.contains("\"private_key\""));
    assert!(wire.contains("\"mtu\":1420"));
    let roundtrip: Node = serde_json::from_str(&wire).unwrap();
    assert_eq!(roundtrip.derive_id(), id);
    let rt_cfg = roundtrip.wireguard().unwrap();
    assert_eq!(rt_cfg.reserved, Some([1, 2, 3]));
    assert_eq!(rt_cfg.persistent_keepalive, Some(25));

    wg.wireguard_mut().unwrap().mtu = Some(400);
    assert!(wg.validate().is_err());
    wg.wireguard_mut().unwrap().mtu = Some(1420);
    wg.wireguard_mut().unwrap().local_address = vec!["not-an-ip".into()];
    assert!(wg.validate().is_err());
}

#[test]
fn canonical_key_exchange_groups_and_flat_naive_tls_default() {
    let mut node_a = Node {
        name: "kex".into(),
        address: "example.com:443".into(),
        host: "example.com".into(),
        port: 443,
        outbound: OutboundConfig::Trojan(crate::node::TrojanConfig {
            password: Some("pw".into()),
            tls: crate::node::TlsOptions {
                enabled: true,
                key_exchange_groups: vec!["X25519MLKEM768".into(), "P-256".into()],
                ..Default::default()
            },
            ..Default::default()
        }),
        ..Default::default()
    };
    let mut node_b = node_a.clone();
    node_b.tls_mut().unwrap().key_exchange_groups = vec![
        "x25519mlkem768".into(),
        "secp256r1".into(),
        "X25519MLKEM768".into(),
    ];
    node_a.normalize_stream_transport().unwrap();
    node_b.normalize_stream_transport().unwrap();
    assert_eq!(node_a.derive_id(), node_b.derive_id());

    let naive_node: Node = serde_json::from_str(
        r#"{
            "tag": "flat-naive",
            "type": "naive",
            "server": "example.com",
            "server_port": 443,
            "username": "user",
            "password": "pw"
        }"#,
    )
    .unwrap();
    assert!(naive_node.tls().unwrap().enabled);
    assert!(Node::from_share_link("https://user:pw@example.com:443?tls=0").is_err());
}

#[test]
fn masque_validation_identity_wire_and_share_link() {
    let mut node: Node = serde_json::from_str(
        r#"{
            "tag": "masque-h3",
            "type": "masque",
            "server": "example.com",
            "server_port": 443,
            "username": "alice",
            "password": "secret",
            "local_address": ["10.0.0.2/32", "fd00::2/128"],
            "path": "/.well-known/masque/ip/{target}/{ipproto}/",
            "mtu": 1400,
            "congestion_control": "BBR"
        }"#,
    )
    .unwrap();
    node.validate().unwrap();
    assert!(!node.supports_tunneled_dial());
    let cfg = node.masque().unwrap();
    assert!(cfg.tls.enabled);
    assert_eq!(cfg.effective_version(), 3);
    assert_eq!(cfg.effective_mtu(), 1400);
    assert_eq!(cfg.effective_path(), "/.well-known/masque/ip/*/*/");
    assert_eq!(cfg.congestion.as_deref(), Some("bbr"));

    let id = node.derive_id();
    let wire = serde_json::to_string(&node).unwrap();
    assert!(wire.contains("\"mtu\":1400"));
    assert!(wire.contains("\"enabled\":true"));
    let roundtrip: Node = serde_json::from_str(&wire).unwrap();
    assert_eq!(roundtrip.derive_id(), id);

    // Plain h2c behind reverse proxy succeeds when version=2 and tls.enabled=false; H3 requires TLS.
    let plain_h2c: Node = serde_json::from_str(
        r#"{
            "tag": "masque-h2c",
            "type": "masque",
            "server": "127.0.0.1",
            "server_port": 8080,
            "version": 2,
            "tls": { "enabled": false }
        }"#,
    )
    .unwrap();
    plain_h2c.validate().unwrap();
    assert!(!plain_h2c.masque().unwrap().tls.enabled);

    assert!(
        serde_json::from_str::<Node>(
            r#"{
                "tag": "masque-bad",
                "type": "masque",
                "server": "127.0.0.1",
                "server_port": 443,
                "tls": { "enabled": false }
            }"#,
        )
        .is_err()
    );
    let mut bad_h3 = plain_h2c.clone();
    bad_h3.masque_mut().unwrap().version = None;
    assert!(bad_h3.validate().is_err());

    // Reject prohibited hop-by-hop header and out-of-range MTU.
    node.masque_mut().unwrap().mtu = Some(1200);
    assert!(node.validate().is_err());
    node.masque_mut().unwrap().mtu = Some(1400);
    node.masque_mut()
        .unwrap()
        .headers
        .insert("upgrade".into(), "connect-ip".into());
    assert!(node.validate().is_err());

    // Share link parsing (`masque://` with userinfo, path, version, pin_sha256, fallback flag).
    let link = Node::from_share_link(
        "masque://alice:secret@proxy.example:8443/custom/ip?version=2&disable_version_fallback=true&mtu=1500&ip=10.1.0.2/32&pin_sha256=sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=#my-masque",
    )
    .unwrap();
    assert_eq!(link.name, "my-masque");
    assert_eq!(link.protocol(), NodeProtocol::Masque);
    let m = link.masque().unwrap();
    assert!(m.tls.enabled);
    assert_eq!(m.username.as_deref(), Some("alice"));
    assert_eq!(m.password.as_deref(), Some("secret"));
    assert_eq!(m.version, Some(2));
    assert!(m.disable_version_fallback);
    assert_eq!(m.mtu, Some(1500));
    assert_eq!(m.path.as_deref(), Some("/custom/ip"));
    assert_eq!(m.local_address, vec!["10.1.0.2/32"]);
    assert_eq!(
        m.tls.pin_sha256.as_deref(),
        Some("sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
    );

    // Plain h2c share link.
    let plain_link =
        Node::from_share_link("masque://127.0.0.1:8080/?version=1&tls=0#plain").unwrap();
    assert!(!plain_link.masque().unwrap().tls.enabled);
    assert_eq!(plain_link.masque().unwrap().path.as_deref(), Some("/"));
}

#[test]
fn tls_fragment_wire_validation_and_identity() {
    let mut node_a: Node = serde_json::from_str(
        r#"{
            "tag": "frag-trojan",
            "type": "trojan",
            "server": "example.com",
            "server_port": 443,
            "password": "secret",
            "tls": {
                "enabled": true,
                "fragment": true,
                "fragment_fallback_delay": "500ms",
                "record_fragment": true
            }
        }"#,
    )
    .unwrap();
    node_a.validate().unwrap();
    let tls = node_a.tls().unwrap();
    assert!(tls.fragment);
    assert_eq!(tls.fragment_fallback_delay.as_deref(), Some("500ms"));
    assert!(tls.record_fragment);

    let wire = serde_json::to_string_pretty(&node_a).unwrap();
    assert!(wire.contains("\"fragment\": true"));
    assert!(wire.contains("\"fragment_fallback_delay\": \"500ms\""));
    assert!(wire.contains("\"record_fragment\": true"));

    let mut node_b = node_a.clone();
    node_b.tls_mut().unwrap().fragment_fallback_delay = Some("0.5s".into());
    assert_eq!(node_a.derive_id(), node_b.derive_id());

    node_b.tls_mut().unwrap().record_fragment = false;
    assert_ne!(node_a.derive_id(), node_b.derive_id());

    node_a.tls_mut().unwrap().fragment_fallback_delay = Some("not-a-duration".into());
    assert!(node_a.validate().is_err());
}

#[test]
fn dialer_options_wire_validation_identity_and_detour_binding() {
    let mut entry: Node = serde_json::from_str(
        r#"{
            "tag": "entry",
            "type": "trojan",
            "server": "198.51.100.1",
            "server_port": 443,
            "password": "secret",
            "bind_interface": "eth0",
            "inet4_bind_address": "192.0.2.10",
            "routing_mark": 255,
            "connect_timeout": "3s",
            "tcp_fast_open": true,
            "tcp_multi_path": true,
            "udp_fragment": false
        }"#,
    )
    .unwrap();
    entry.id = entry.derive_id();
    entry.validate().unwrap();
    assert_eq!(entry.dialer.bind_interface.as_deref(), Some("eth0"));
    assert_eq!(
        entry.dialer.inet4_bind_address,
        Some("192.0.2.10".parse().unwrap())
    );
    assert_eq!(entry.dialer.routing_mark, Some(255));
    assert_eq!(entry.dialer.connect_timeout.as_deref(), Some("3s"));
    assert!(entry.dialer.tcp_fast_open);
    assert!(entry.dialer.tcp_multi_path);
    assert_eq!(entry.dialer.udp_fragment, Some(false));

    let wire = serde_json::to_string(&entry).unwrap();
    let round: Node = serde_json::from_str(&wire).unwrap();
    assert_eq!(round.dialer, entry.dialer);
    assert_eq!(round.derive_id(), entry.derive_id());

    let mut exit: Node = serde_json::from_str(
        r#"{
            "tag": "exit",
            "type": "vless",
            "server": "198.51.100.2",
            "server_port": 443,
            "uuid": "00000000-0000-4000-8000-000000000001",
            "detour": "entry"
        }"#,
    )
    .unwrap();
    exit.id = exit.derive_id();
    assert_ne!(exit.derive_id(), {
        let mut bare = exit.clone();
        bare.dialer.detour = None;
        bare.derive_id()
    });

    let mut nodes = vec![entry.clone(), exit.clone()];
    super::bind_node_collection(&mut nodes).unwrap();
    assert_eq!(nodes[1].resolved_detour_hops(), Some(&[entry.id][..]));
    super::validate_node_collection(&nodes).unwrap();

    let mut bad_iface = entry.clone();
    bad_iface.dialer.bind_interface = Some("bad iface/0".into());
    assert!(bad_iface.validate().is_err());

    let mut cycle = entry.clone();
    cycle.dialer.detour = Some("exit".into());
    let mut cyclic_nodes = vec![cycle, exit];
    assert!(super::bind_node_collection(&mut cyclic_nodes).is_err());
}

#[test]
fn test_phase_2_2_http_h3_naive_quic_http_transport_and_masque_options() {
    let raw = r#"[
        {
            "tag": "http-h3",
            "type": "http",
            "server": "127.0.0.1",
            "server_port": 443,
            "version": 3,
            "disable_version_fallback": true,
            "h3_congestion_control": "bbr",
            "tls": { "enabled": true, "server_name": "example.com" }
        },
        {
            "tag": "naive-quic",
            "type": "naive",
            "server": "127.0.0.1",
            "server_port": 443,
            "username": "u",
            "password": "p",
            "quic": true,
            "quic_congestion_control": "bbr2",
            "tls": { "enabled": true, "server_name": "example.com" }
        },
        {
            "tag": "vless-http",
            "type": "vless",
            "server": "127.0.0.1",
            "server_port": 80,
            "uuid": "00000000-0000-4000-8000-000000000001",
            "transport": {
                "type": "http",
                "host": ["cdn.example.com"],
                "path": "/stream",
                "method": "PUT",
                "headers": { "X-Custom": "1" }
            }
        },
        {
            "tag": "masque-ext",
            "type": "masque",
            "server": "127.0.0.1",
            "server_port": 443,
            "version": 2,
            "http2_connect_mode": "plain",
            "capsule_include_context_id": false,
            "address": ["10.99.0.2/32"],
            "address_mode": "request",
            "advertise_routes": ["10.0.0.0/8"],
            "tls": { "enabled": true }
        }
    ]"#;
    let nodes: Vec<Node> = serde_json::from_str(raw).expect("parse phase 2.2 nodes");
    for n in &nodes {
        n.validate().expect("valid phase 2.2 node");
        let serialized = serde_json::to_string(n).expect("serialize");
        let reparsed: Node = serde_json::from_str(&serialized).expect("reparse");
        assert_eq!(reparsed.derive_id(), n.derive_id());
    }
    assert_eq!(nodes[0].http().unwrap().http_version.as_deref(), Some("h3"));
    assert!(nodes[0].http().unwrap().disable_version_fallback);
    assert_eq!(
        nodes[1].naive().unwrap().quic_congestion_control.as_deref(),
        Some("bbr")
    );
    assert!(nodes[1].naive().unwrap().quic);
    assert_eq!(
        nodes[2].transport().unwrap().http_method.as_deref(),
        Some("PUT")
    );
    assert!(nodes[3].masque().unwrap().is_plain_h2_connect());
    assert!(!nodes[3].masque().unwrap().includes_capsule_context_id());
    assert!(nodes[3].masque().unwrap().requests_static_addresses());
}
