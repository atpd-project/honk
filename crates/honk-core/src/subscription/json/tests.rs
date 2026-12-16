use honk_config::node::{VlessMultiplex, VlessUdpEncoding};
use honk_config::types::NodeProtocol;

use super::*;

pub(super) fn json(input: &str) -> Value {
    serde_json::from_str(input).unwrap()
}

#[test]
fn sip008_wrappers_and_server_lists_normalize_to_shadowsocks() {
    for input in [
        r#"{"version":1,"servers":[{"id":"00000000-0000-4000-8000-000000000001","remarks":"sip-node","server":"sip.example","server_port":8388,"method":"aes-256-gcm","password":"password","plugin":"","plugin_opts":""}]}"#,
        r#"[{"remarks":"sip-node","server":"sip.example","server_port":8388,"method":"aes-256-gcm","password":"password"}]"#,
        r#"{"version":2,"servers":[{"remarks":"sip-node","server":"sip.example","server_port":8388,"method":"aes-256-gcm","password":"password"}]}"#,
    ] {
        let subscription_id = uuid::Uuid::new_v4();
        let nodes = parse_json_subscription(json(input), Some(subscription_id)).unwrap();
        assert_eq!(nodes.len(), 1);
        let node = &nodes[0];
        assert_eq!(node.protocol(), NodeProtocol::SS);
        assert_eq!(node.name, "sip-node");
        assert_eq!(node.host(), "sip.example");
        assert_eq!(node.port, 8388);
        assert_eq!(node.subscription_id, Some(subscription_id));
        let shadowsocks = node.shadowsocks().unwrap();
        assert_eq!(shadowsocks.encryption.as_deref(), Some("aes-256-gcm"));
        assert_eq!(shadowsocks.password.as_deref(), Some("password"));
    }
}

#[test]
fn sing_box_outbounds_preserve_supported_protocol_configuration() {
    let nodes = parse_json_subscription(
        json(
            r#"{
                  "outbounds": [
                    {"type":"selector","tag":"select","outbounds":["ss"]},
                    {"type":"urltest","tag":"auto","outbounds":["ss"]},
                    {"type":"direct","tag":"direct"},
                    {"type":"block","tag":"block"},
                    {"type":"dns","tag":"dns"},
                    {"type":"shadowsocks","tag":"ss","server":"ss.example","server_port":8388,"method":"aes-256-gcm","password":"ss-password"},
                    {"type":"socks","tag":"socks","server":"socks.example","server_port":1080,"version":"5","username":"user","password":"socks-password"},
                    {"type":"vmess","tag":"vmess","server":"vmess.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000002","security":"auto","alter_id":0,"network":"tcp","tls":{"enabled":true,"server_name":"vmess-sni.example","insecure":true},"transport":{"type":"ws","path":"/socket","headers":{"Host":"ws-host.example"}}},
                    {"type":"vless","tag":"vless","server":"vless.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000003","tls":{"enabled":true,"server_name":"vless-sni.example","reality":{"enabled":true,"public_key":"jHkr1EmJCyQxjU0HXJlNblVdXB4Z7yODHJhgJ5lqmzc","short_id":"abcd"},"utls":{"enabled":true,"fingerprint":"chrome"}},"transport":{"type":"grpc","service_name":"TunService"}},
                    {"type":"trojan","tag":"trojan","server":"trojan.example","server_port":443,"password":"trojan-password","tls":{"enabled":true,"server_name":"trojan-sni.example"}},
                    {"type":"hysteria2","tag":"hy2","server":"hy2.example","server_ports":["20000:20002","8443"],"hop_interval":"15s","up_mbps":100,"down_mbps":200,"password":"hy2-password","obfs":{"type":"salamander","password":"obfs-password"},"initial_stream_receive_window":1048576,"initial_connection_receive_window":2097152,"disable_path_mtu_discovery":true,"tls":{"enabled":true,"server_name":"hy2-sni.example","insecure":true,"alpn":["h3"]}},
                    {"type":"tuic","tag":"tuic","server":"tuic.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000004","password":"tuic-password","congestion_control":"bbr","udp_relay_mode":"native","initial_packet_size":1252,"tls":{"enabled":true,"server_name":"tuic-sni.example","alpn":["h3","tuic"]}},
                    {"type":"anytls","tag":"anytls","server":"anytls.example","server_port":443,"password":"anytls-password","network":"tcp","min_idle_session":4,"idle_session_check_interval":"30s","idle_session_timeout":"1m","tls":{"enabled":true,"server_name":"anytls-sni.example","alpn":["h2"]}}
                  ]
                }"#,
        ),
        None,
    )
    .unwrap();

    assert_eq!(nodes.len(), 8);
    assert_eq!(
        nodes.iter().map(Node::protocol).collect::<Vec<_>>(),
        vec![
            NodeProtocol::SS,
            NodeProtocol::Socks5,
            NodeProtocol::VMess,
            NodeProtocol::VLess,
            NodeProtocol::Trojan,
            NodeProtocol::Hysteria2,
            NodeProtocol::Tuic,
            NodeProtocol::AnyTLS,
        ]
    );

    let vmess = &nodes[2];
    assert_eq!(vmess.network(), Some("tcp"));
    assert_eq!(vmess.transport().unwrap().transport, "ws");
    assert_eq!(
        vmess.transport().unwrap().ws_path.as_deref(),
        Some("/socket")
    );
    assert_eq!(
        vmess.transport().unwrap().ws_host.as_deref(),
        Some("ws-host.example")
    );
    assert_eq!(
        vmess.tls().unwrap().sni.as_deref(),
        Some("vmess-sni.example")
    );
    assert!(vmess.tls().unwrap().skip_cert_verify);

    let vless = nodes[3].vless().unwrap();
    assert_eq!(vless.udp_encoding, VlessUdpEncoding::Xudp);
    assert_eq!(vless.transport.transport, "grpc");
    assert_eq!(vless.transport.grpc_service.as_deref(), Some("TunService"));
    assert_eq!(
        vless.tls.reality_public_key.as_deref(),
        Some("jHkr1EmJCyQxjU0HXJlNblVdXB4Z7yODHJhgJ5lqmzc")
    );
    assert_eq!(vless.tls.reality_short_id.as_deref(), Some("abcd"));

    let hy2 = nodes[5].hysteria2().unwrap();
    assert_eq!(nodes[5].port, 20_000);
    assert_eq!(hy2.auth.as_deref(), Some("hy2-password"));
    assert_eq!(hy2.obfs.as_deref(), Some("obfs-password"));
    assert_eq!(hy2.up_mbps, Some(100));
    assert_eq!(hy2.down_mbps, Some(200));
    assert_eq!(hy2.port_hopping.as_deref(), Some("20000-20002,8443"));
    assert_eq!(hy2.hop_interval, Some(15));
    assert_eq!(hy2.init_stream_recv_window, Some(1_048_576));
    assert_eq!(hy2.init_conn_recv_window, Some(2_097_152));
    assert!(hy2.quic.disable_mtu_discovery);

    let tuic = nodes[6].tuic().unwrap();
    assert_eq!(tuic.congestion.as_deref(), Some("bbr"));
    assert_eq!(tuic.alpn.as_deref(), Some("h3,tuic"));
    assert_eq!(tuic.quic.mtu, Some(1252));

    let anytls = nodes[7].anytls().unwrap();
    assert_eq!(anytls.tls.alpn, ["h2"]);
    assert_eq!(anytls.network.as_deref(), Some("tcp"));
    assert_eq!(anytls.min_idle_session, Some(4));
    assert_eq!(anytls.idle_session_check_interval, Some(30));
    assert_eq!(anytls.idle_session_timeout, Some(60));
}

#[test]
fn sing_box_imports_tuic_mtu_discovery_aliases() {
    use serde_json::json;
    for protocol in ["tuic"] {
        let short = "disable_mtu_discovery";
        let path = "disable_path_mtu_discovery";
        let peer = |port: u16, key: &str, value: serde_json::Value| {
            json!({
                "type": protocol, "server": "edge.example", "server_port": port,
                "uuid": "11111111-1111-4111-8111-111111111111", "password": "p",
                "tls": {"enabled": true}, (key): value,
            })
        };
        let mut conflict = peer(444, short, false.into());
        conflict[path] = true.into();
        let mut equal = peer(447, path, true.into());
        equal[short] = true.into();
        let feed = json!({"outbounds": [
            peer(443, short, true.into()), conflict, peer(445, path, true.into()),
            peer(446, short, "true".into()), equal, peer(448, path, serde_json::Value::Null),
            peer(449, path, false.into()), peer(450, short, false.into()),
        ]});
        for body in [feed.to_string(), serde_yaml::to_string(&feed).unwrap()] {
            let mut diagnostics = Vec::new();
            let nodes = crate::subscription::parse_subscription_content_with_diagnostics(
                &Default::default(),
                &body,
                &mut diagnostics,
            )
            .unwrap();
            assert_eq!(
                nodes
                    .iter()
                    .map(|n| (n.port, n.quic().unwrap().disable_mtu_discovery))
                    .collect::<Vec<_>>(),
                [(443, true), (445, true), (449, false), (450, false)],
                "{protocol}"
            );
            assert_eq!(
                diagnostics
                    .iter()
                    .map(|d| (d.entry_index.unwrap(), d.code))
                    .collect::<Vec<_>>(),
                [2, 4, 5, 6].map(|index| (index, "malformed-subscription-entry"))
            );
        }
    }
}

#[test]
fn sing_box_websocket_headers_are_imported() {
    let nodes = parse_json_subscription(
        json(
            r#"{"outbounds":[{"type":"vmess","tag":"vmess","server":"ws.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000002","security":"auto","alter_id":0,"network":"tcp","transport":{"type":"ws","path":"/socket","headers":{"Host":"ws-host.example","User-Agent":"Mozilla/5.0 (X11; Linux x86_64)","user-agent":"Mozilla/5.0 (X11; Linux x86_64)","Origin":"","X-Blank":" ","Ignored":null}}}]}"#,
        ),
        None,
    )
    .unwrap();
    let transport = nodes[0].transport().unwrap();
    assert_eq!(transport.ws_host.as_deref(), Some("ws-host.example"));
    assert_eq!(
        transport.ws_headers["user-agent"],
        "Mozilla/5.0 (X11; Linux x86_64)"
    );
    assert_eq!(transport.ws_headers["origin"], "");
    assert_eq!(transport.ws_headers["x-blank"], " ");
    assert_eq!(transport.ws_headers.len(), 3);
}

#[test]
fn sing_box_websocket_header_rejections_preserve_valid_siblings() {
    for headers in [
        serde_json::json!({"User-Agent": "one", "user-agent": ""}),
        serde_json::json!({"User-Agent": "one", "Connection": ""}),
        serde_json::json!({"User-Agent": "one", "X-Test": "\r\n"}),
        serde_json::json!({"User-Agent": "one", "X-Test": "\t"}),
        serde_json::json!({"User-Agent": "one", "X-Test": false}),
        serde_json::json!({"User-Agent": "one", "X-Test": 0}),
        serde_json::json!({"User-Agent": "one", "X-Test": []}),
        serde_json::json!({"User-Agent": "one", "X-Test": {}}),
    ] {
        let input = serde_json::json!({"outbounds": [
            {"type": "vless", "tag": "rejected", "server": "ws.example",
             "server_port": 443, "uuid": "00000000-0000-4000-8000-000000000001",
             "transport": {"type": "ws", "headers": headers}},
            {"type": "socks", "tag": "survivor", "server": "127.0.0.1",
             "server_port": 1080}
        ]});
        let nodes = parse_json_subscription(json(&input.to_string()), None).unwrap();
        assert_eq!(
            nodes
                .iter()
                .map(|node| node.name.as_str())
                .collect::<Vec<_>>(),
            ["survivor"]
        );
    }
}

#[test]
fn sing_box_vless_packet_settings_preserve_source_defaults_and_network_gate() {
    let nodes = parse_json_subscription(
        json(
            r#"{"outbounds":[
                  {"type":"vless","tag":"default-xudp","server":"one.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000011"},
                  {"type":"vless","tag":"default-xudp-disabled","server":"disabled-default.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000010","network":"tcp"},
                  {"type":"vless","tag":"native-enabled","server":"two.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000012","packet_encoding":"","multiplex":{"enabled":false}},
                  {"type":"vless","tag":"native-disabled","server":"three.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000013","network":"tcp","packet_encoding":""},
                  {"type":"vless","tag":"xudp-disabled","server":"four.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000014","network":"tcp","packet_encoding":"xudp"},
                  {"type":"vless","tag":"native-vision-tcp","server":"five.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000015","network":"tcp","packet_encoding":"","flow":"xtls-rprx-vision","tls":{"enabled":true}},
                  {"type":"vless","tag":"h2mux-disabled","server":"six.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000016","network":"tcp","multiplex":{"enabled":true,"protocol":"h2mux","padding":true}},
                  {"type":"vless","tag":"uot","server":"seven.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000017","udp_over_tcp":{"enabled":true,"version":2}},
                  {"type":"vless","tag":"wrapper-precedence","server":"eight.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000018","packet_encoding":"","multiplex":{"enabled":true,"protocol":"h2mux"}},
                  {"type":"vless","tag":"disabled-wrapper-default","server":"nine.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000019","multiplex":{"enabled":false}},
                  {"type":"vless","tag":"xudp-wrapper-precedence","server":"ten.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000020","packet_encoding":"xudp","multiplex":{"enabled":true,"protocol":"h2mux"}}
                ]}"#,
        ),
        None,
    )
    .unwrap();

    assert_eq!(
        nodes
            .iter()
            .map(|node| node.name.as_str())
            .collect::<Vec<_>>(),
        [
            "default-xudp",
            "default-xudp-disabled",
            "native-enabled",
            "native-disabled",
            "xudp-disabled",
            "native-vision-tcp",
            "h2mux-disabled",
            "uot",
            "wrapper-precedence",
            "disabled-wrapper-default",
            "xudp-wrapper-precedence",
        ]
    );
    assert_eq!(
        nodes
            .iter()
            .map(|node| {
                let config = node.vless().unwrap();
                (config.udp_encoding, config.multiplex, config.udp_enabled())
            })
            .collect::<Vec<_>>(),
        [
            (VlessUdpEncoding::Xudp, VlessMultiplex::Off, true),
            (VlessUdpEncoding::Auto, VlessMultiplex::Off, false),
            (VlessUdpEncoding::Native, VlessMultiplex::Off, true),
            (VlessUdpEncoding::Auto, VlessMultiplex::Off, false),
            (VlessUdpEncoding::Auto, VlessMultiplex::Off, false),
            (VlessUdpEncoding::Auto, VlessMultiplex::Off, false),
            (
                VlessUdpEncoding::Auto,
                VlessMultiplex::H2 { padding: true },
                false,
            ),
            (VlessUdpEncoding::UotV2, VlessMultiplex::Off, true,),
            (
                VlessUdpEncoding::Auto,
                VlessMultiplex::H2 { padding: false },
                true,
            ),
            (VlessUdpEncoding::Xudp, VlessMultiplex::Off, true),
            (
                VlessUdpEncoding::Auto,
                VlessMultiplex::H2 { padding: false },
                true,
            ),
        ]
    );
    assert!(nodes.iter().all(|node| node.id == node.derive_id()));
}

#[test]
fn sing_box_vmess_uot_versions_and_restrictions() {
    let parse = |fields: &str| {
        let body = format!(
            r#"{{"outbounds":[{{"type":"vmess","tag":"n","server":"example.com","server_port":443,"uuid":"11111111-1111-4111-8111-111111111111",{fields}}}]}}"#
        );
        parse_json_subscription(json(&body), None)
    };
    for (fields, uot, udp) in [
        (r#""network":"udp""#, false, false),
        (r#""udp_over_tcp":false"#, false, false),
        (r#""udp_over_tcp":true"#, true, true),
        (r#""udp_over_tcp":{"enabled":true,"version":2}"#, true, true),
        (r#""udp_over_tcp":true,"network":"tcp""#, true, false),
    ] {
        let nodes = parse(fields).unwrap();
        let config = nodes[0].vmess().unwrap();
        assert_eq!(
            (config.udp_over_tcp, config.udp_enabled()),
            (uot, udp),
            "{fields}"
        );
    }
    for (encoding, expected) in [("native", "native"), ("none", "native"), ("xudp", "xudp")] {
        let nodes = parse(&format!(r#""packet_encoding":"{encoding}""#)).unwrap();
        let config = nodes[0].vmess().unwrap();
        assert_eq!(config.packet_encoding.as_deref(), Some(expected));
        assert!(config.udp_enabled());
    }
    for value in [
        r#"{"enabled":true,"version":1}"#,
        r#"{"enabled":true,"version":0}"#,
        r#"{"enabled":true,"other":false}"#,
        r#""true""#,
    ] {
        assert!(
            parse(&format!(r#""udp_over_tcp":{value}"#)).is_err(),
            "{value}"
        );
    }
    for field in [
        r#""packet_encoding":"xudp""#,
        r#""multiplex":{"enabled":true}"#,
        r#""global_padding":true"#,
        r#""authenticated_length":true"#,
        r#""alter_id":1"#,
    ] {
        assert!(
            parse(&format!(r#""udp_over_tcp":true,{field}"#)).is_err(),
            "{field}"
        );
    }
}

#[test]
fn sing_box_rejects_removed_vless_mode_before_projection() {
    assert!(matches!(
        sing_box::normalize(json(r#"{"type":"vless","vless_mode":null}"#)),
        Err("VLESS vless_mode was removed")
    ));
    let nodes = parse_json_subscription(
        json(
            r#"{"outbounds":[
                  {"type":"vless","tag":"null","server":"null.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000071","vless_mode":null},
                  {"type":"vless","tag":"empty","server":"empty.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000072","vless_mode":""},
                  {"type":"vless","tag":"false","server":"false.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000073","vless_mode":false},
                  {"type":"vless","tag":"old-value","server":"old.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000074","vless_mode":"legacy"},
                  {"type":"vmess","tag":"vmess-unchanged","server":"vmess.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000075","vless_mode":"xudp"}
                ]}"#,
        ),
        None,
    )
    .unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].name, "vmess-unchanged");
}

const C10_SING_BOX_TRANSPORTS: &str = r#"{"outbounds":[
      {"type":"vless","tag":"packet-tcp-stream-tcp","server":"raw.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000025","network":"tcp","transport":{"type":"tcp"}},
      {"type":"vless","tag":"packet-tcp-stream-ws","server":"ws.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000027","network":"tcp","transport":{"type":"ws"}},
      {"type":"vless","tag":"packet-tcp-stream-grpc","server":"grpc.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000028","network":"tcp","transport":{"type":"grpc"}},
      {"type":"vless","tag":"raw-tcp-active-settings","server":"active.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000029","network":"tcp","transport":{"type":"tcp","path":"/must-not-ignore"}},
      {"type":"vless","tag":"unsupported-h2-stream","server":"h2.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000026","network":"tcp","transport":{"type":"h2"}}
    ]}"#;

#[test]
fn c10_sing_box_packet_network_and_stream_transport_are_separate() {
    let nodes = parse_json_subscription(json(C10_SING_BOX_TRANSPORTS), None).unwrap();
    assert_eq!(nodes.len(), 3);
    assert_eq!(
        nodes
            .iter()
            .map(|node| node.name.as_str())
            .collect::<Vec<_>>(),
        [
            "packet-tcp-stream-tcp",
            "packet-tcp-stream-ws",
            "packet-tcp-stream-grpc"
        ]
    );
    assert_eq!(nodes[0].network(), Some("tcp"));
    assert_eq!(nodes[0].transport().unwrap().transport, "tcp");
    assert_eq!(nodes[1].network(), Some("tcp"));
    assert_eq!(nodes[1].transport().unwrap().transport, "ws");
    assert_eq!(nodes[2].network(), Some("tcp"));
    assert_eq!(nodes[2].transport().unwrap().transport, "grpc");
}

const C11_SING_BOX_PACKET_NETWORKS: &str = r#"{"outbounds":[
      {"type":"vless","tag":"packet-udp-stream-ws","server":"udp.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000029","network":"udp","transport":{"type":"ws"}},
      {"type":"vless","tag":"packet-list-stream-grpc","server":"list.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000030","network":"tcp,udp","transport":{"type":"grpc"}},
      {"type":"vless","tag":"packet-empty","server":"empty.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000031","network":"","transport":{"type":"tcp"}},
      {"type":"vless","tag":"packet-null","server":"null.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000032","network":null,"transport":{"type":"ws"}},
      {"type":"anytls","tag":"native-anytls-udp","server":"native-anytls.example","server_port":443,"password":"password","network":"udp","tls":{"enabled":true}},
      {"type":"vless","tag":"packet-unknown","server":"unknown.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000033","network":"quic","transport":{"type":"tcp"}}
    ]}"#;

#[test]
fn c11_sing_box_packet_networks_do_not_rewrite_stream_transport() {
    let nodes = parse_json_subscription(json(C11_SING_BOX_PACKET_NETWORKS), None).unwrap();
    assert_eq!(nodes.len(), 5);
    assert_eq!(
        nodes
            .iter()
            .map(|node| node.name.as_str())
            .collect::<Vec<_>>(),
        [
            "packet-udp-stream-ws",
            "packet-list-stream-grpc",
            "packet-empty",
            "packet-null",
            "native-anytls-udp"
        ]
    );
    assert!(nodes[0].vless().unwrap().udp_enabled());
    assert_eq!(nodes[0].transport().unwrap().transport, "ws");
    assert!(nodes[1].vless().unwrap().udp_enabled());
    assert_eq!(nodes[1].transport().unwrap().transport, "grpc");
    assert_eq!(nodes[2].network(), None);
    assert_eq!(nodes[2].transport().unwrap().transport, "tcp");
    assert_eq!(nodes[3].network(), None);
    assert_eq!(nodes[3].transport().unwrap().transport, "ws");
    assert_eq!(nodes[4].anytls().unwrap().network.as_deref(), Some("udp"));
}

#[test]
fn sing_box_empty_grpc_and_tuic_defaults_are_preserved() {
    let nodes = parse_json_subscription(
        json(
            r#"{"outbounds":[
                  {"type":"vless","tag":"grpc-default","server":"one.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000015","transport":{"type":"grpc"}},
                  {"type":"vless","tag":"grpc-empty","server":"two.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000016","transport":{"type":"grpc","service_name":""}},
                  {"type":"tuic","tag":"tuic-missing-password","server":"three.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000017","tls":{"enabled":true}},
                  {"type":"tuic","tag":"tuic-empty-password","server":"four.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000018","password":"","tls":{"enabled":true}}
                ]}"#,
        ),
        None,
    )
    .unwrap();

    assert_eq!(nodes.len(), 4);
    assert_eq!(
        nodes[0].transport().unwrap().grpc_service.as_deref(),
        Some("")
    );
    assert_eq!(
        nodes[1].transport().unwrap().grpc_service.as_deref(),
        Some("")
    );
    assert!(nodes[2].tuic().unwrap().password.is_none());
    assert_eq!(nodes[3].tuic().unwrap().password.as_deref(), Some(""));
}

#[test]
fn malformed_nodes_do_not_poison_valid_siblings() {
    let nodes = parse_json_subscription(
        json(
            r#"{"outbounds":[
                  {"type":"selector","tag":"select","outbounds":["good"]},
                  {"type":"vless","tag":"bad-packet-mode","server":"bad.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000021","packet_encoding":"packet-bogus"},
                  {"type":"hysteria2","tag":"bad-hop-range","server":"bad-hop.example","server_ports":["9000:8000"],"password":"password","tls":{"enabled":true}},
                  {"type":"hysteria2","tag":"bad-hy2-alpn","server":"bad-hy2.example","server_port":443,"password":"password","tls":{"enabled":true,"alpn":["hq-29"]}},
                  {"type":"anytls","tag":"bad-anytls-alpn","server":"bad-anytls.example","server_port":443,"password":"password","tls":{"enabled":true,"alpn":["h2",42]}},
                  {"type":"tuic","tag":"missing-tuic-uuid","server":"missing-tuic.example","server_port":443,"password":"password","tls":{"enabled":true}},
                  {"type":"shadowsocks","tag":"plugin","server":"plugin.example","server_port":8388,"method":"aes-256-gcm","password":"password","plugin":"kcptun"},
                  {"type":"shadowsocks","tag":"good","server":"good.example","server_port":8388,"method":"aes-256-gcm","password":"password"}
                ]}"#,
        ),
        None,
    )
    .unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].name, "good");
    assert_eq!(nodes[0].protocol(), NodeProtocol::SS);
}

#[test]
fn malformed_or_unrepresentable_json_inputs_fail_without_echoing_values() {
    for input in [
        r#"{"outbounds":[{"type":"vless","server":"secret.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000031","packet_encoding":"packet-bogus"}]}"#,
        r#"{"outbounds":[{"type":"vmess","server":"secret.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000031","security":"aes-128-cfb"}]}"#,
        r#"{"outbounds":[{"type":"vless","server":"secret.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000031","packet_encoding":"","multiplex":{"enabled":true,"protocol":"yamux"}}]}"#,
        r#"{"outbounds":[{"type":"trojan","server":"secret.example","server_port":443,"password":"secret-password","tls":{"enabled":true},"transport":{"type":"kcp","path":"/secret"}}]}"#,
        r#"{"outbounds":[{"type":"trojan","server":"secret.example","server_port":443,"password":"secret-password"}]}"#,
        r#"{"outbounds":[{"type":"vless","server":"secret.example","server_port":443,"uuid":"00000000-0000-4000-8000-000000000031","detour":"secret-hop"}]}"#,
        r#"{"version":3,"servers":[{"server":"secret.example","server_port":8388,"method":"aes-256-gcm","password":"secret-password"}]}"#,
    ] {
        let error = parse_json_subscription(json(input), None)
            .unwrap_err()
            .to_string();
        assert!(!error.contains("secret"));
        assert!(!error.contains("00000000-0000-4000-8000-000000000031"));
    }
}

#[test]
fn structural_or_unknown_only_sing_box_body_is_rejected() {
    for input in [
        r#"{"outbounds":[]}"#,
        r#"{"outbounds":[{"type":"selector","tag":"select","outbounds":[]},{"type":"direct","tag":"direct"},{"type":"brook","tag":"unsupported","server":"proxy.example","server_port":8080}]}"#,
    ] {
        assert!(parse_json_subscription(json(input), None).is_err());
    }
}

#[test]
fn configured_sip008_plugin_is_not_imported_as_plain_shadowsocks() {
    assert!(
        parse_json_subscription(
            json(
                r#"{"version":1,"servers":[{"remarks":"plugin-node","server":"ss.example","server_port":8388,"method":"aes-256-gcm","password":"password","plugin":"kcptun","plugin_opts":"mode=fast"}]}"#,
            ),
            None,
        )
        .is_err()
    );
}
const C09_SIP008_CREDENTIALS: &str = r#"{"servers":[
      {"remarks":"numeric","server":"sip.example","server_port":8388,"method":"aes-256-gcm","password":12345},
      {"remarks":"fractional","server":"fractional.example","server_port":8388,"method":"aes-256-gcm","password":1.25},
      {"remarks":"string-bytes","server":"string.example","server_port":8388,"method":"aes-256-gcm","password":" password-bytes "},
      {"remarks":"bool","server":"bool.example","server_port":8388,"method":"aes-256-gcm","password":true},
      {"remarks":"list","server":"list.example","server_port":8388,"method":"aes-256-gcm","password":[]},
      {"remarks":"map","server":"map.example","server_port":8388,"method":"aes-256-gcm","password":{}}
    ]}"#;
const C09_SING_BOX_CREDENTIALS: &str = r#"{"outbounds":[
      {"type":"shadowsocks","tag":"numeric-password","server":"ss.example","server_port":8388,"method":"aes-256-gcm","password":54321},
      {"type":"hysteria2","tag":"numeric-auth","server":"hy.example","server_port":443,"password":67890,"tls":{"enabled":true}},
      {"type":"socks","tag":"null-password","server":"socks.example","server_port":1080,"password":null},
      {"type":"shadowsocks","tag":"bool-password","server":"bool.example","server_port":8388,"method":"aes-256-gcm","password":true},
      {"type":"shadowsocks","tag":"list-password","server":"list.example","server_port":8388,"method":"aes-256-gcm","password":[]},
      {"type":"shadowsocks","tag":"map-password","server":"map.example","server_port":8388,"method":"aes-256-gcm","password":{}},
      {"type":"vless","tag":"numeric-uuid","server":"uuid.example","server_port":443,"uuid":12345,"tls":{"enabled":true}}
    ]}"#;

#[test]
fn c09_structured_credentials_coerce_native_numbers_and_reject_invalid_types() {
    let sip = parse_json_subscription(json(C09_SIP008_CREDENTIALS), None).unwrap();
    assert_eq!(sip.len(), 3);
    assert_eq!(
        sip[0].shadowsocks().unwrap().password.as_deref(),
        Some("12345")
    );
    assert_eq!(
        sip[1].shadowsocks().unwrap().password.as_deref(),
        Some("1.25")
    );
    assert_eq!(
        sip[2].shadowsocks().unwrap().password.as_deref(),
        Some(" password-bytes ")
    );

    let nodes = parse_json_subscription(json(C09_SING_BOX_CREDENTIALS), None).unwrap();
    assert_eq!(
        nodes
            .iter()
            .map(|node| node.name.as_str())
            .collect::<Vec<_>>(),
        ["numeric-password", "numeric-auth", "null-password"]
    );
    assert_eq!(
        nodes[0].shadowsocks().unwrap().password.as_deref(),
        Some("54321")
    );
    assert_eq!(nodes[1].hysteria2().unwrap().auth.as_deref(), Some("67890"));
    assert_eq!(nodes[2].socks5().unwrap().password, None);
}
const C14_SING_BOX_DURATIONS: &str = r#"{"outbounds":[
      {"type":"hysteria2","tag":"hy2-native-zero","server":"hy2-native.example","server_port":443,"password":"password","hop_interval":0,"tls":{"enabled":true}},
      {"type":"hysteria2","tag":"hy2-text-zero","server":"hy2-text.example","server_port":443,"password":"password","hop_interval":"0","tls":{"enabled":true}},
      {"type":"hysteria2","tag":"hy2-subsecond","server":"hy2-subsecond.example","server_port":443,"password":"password","hop_interval":"500ms","tls":{"enabled":true}},
      {"type":"anytls","tag":"anytls-native-zero","server":"anytls-native.example","server_port":443,"password":"password","idle_session_check_interval":0,"idle_session_timeout":0,"tls":{"enabled":true}},
      {"type":"anytls","tag":"anytls-text-zero-subsecond","server":"anytls-text.example","server_port":443,"password":"password","idle_session_check_interval":"0","idle_session_timeout":"500ms","tls":{"enabled":true}},
      {"type":"anytls","tag":"anytls-missing","server":"anytls-missing.example","server_port":443,"password":"password","tls":{"enabled":true}},
      {"type":"anytls","tag":"anytls-null","server":"anytls-null.example","server_port":443,"password":"password","idle_session_check_interval":null,"idle_session_timeout":null,"tls":{"enabled":true}},
      {"type":"hysteria2","tag":"invalid-hop-type","server":"invalid-hop.example","server_port":443,"password":"password","hop_interval":[],"tls":{"enabled":true}},
      {"type":"anytls","tag":"invalid-anytls-timeout","server":"invalid-anytls.example","server_port":443,"password":"password","idle_session_timeout":{},"tls":{"enabled":true}}
    ]}"#;

#[test]
fn c14_sing_box_durations_preserve_zero_round_subsecond_and_absence() {
    let nodes = parse_json_subscription(json(C14_SING_BOX_DURATIONS), None).unwrap();
    assert_eq!(nodes[0].hysteria2().unwrap().hop_interval, Some(0));
    assert_eq!(nodes[1].hysteria2().unwrap().hop_interval, Some(0));
    assert_eq!(nodes[2].hysteria2().unwrap().hop_interval, Some(1));
    assert_eq!(
        nodes[3].anytls().unwrap().idle_session_check_interval,
        Some(0)
    );
    assert_eq!(nodes[3].anytls().unwrap().idle_session_timeout, Some(0));
    assert_eq!(
        nodes[4].anytls().unwrap().idle_session_check_interval,
        Some(0)
    );
    assert_eq!(nodes[4].anytls().unwrap().idle_session_timeout, Some(1));
    assert!(
        nodes[5]
            .anytls()
            .unwrap()
            .idle_session_check_interval
            .is_none()
    );
    assert!(nodes[5].anytls().unwrap().idle_session_timeout.is_none());
    assert!(
        nodes[6]
            .anytls()
            .unwrap()
            .idle_session_check_interval
            .is_none()
    );
    assert!(nodes[6].anytls().unwrap().idle_session_timeout.is_none());
}

#[test]
fn c14_sing_box_invalid_duration_types_are_rejected_by_entry_policy() {
    let mut fixture = json(C14_SING_BOX_DURATIONS);
    let entries = fixture["outbounds"].as_array_mut().unwrap();
    for invalid in entries.drain(7..) {
        let mut body = Map::new();
        body.insert("outbounds".into(), Value::Array(vec![invalid]));
        assert!(parse_json_subscription(Value::Object(body), None).is_err());
    }
}

#[test]
fn sing_box_imports_shadowsocks_simple_obfs_and_network_tcp() {
    let nodes = parse_json_subscription(
        json(
            r#"{"outbounds":[
              {"type":"shadowsocks","tag":"obfs-tcp","server":"ss.example","server_port":8388,"method":"aes-128-gcm","password":"secret","plugin":"obfs-local","plugin_opts":"obfs=tls;obfs-host=bing.com","network":"tcp"}
            ]}"#,
        ),
        None,
    )
    .unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].network(), Some("tcp"));
    assert_eq!(
        nodes[0].shadowsocks().unwrap().simple_obfs().unwrap(),
        Some(honk_config::node::SimpleObfsConfig {
            mode: honk_config::node::SimpleObfsMode::Tls,
            host: Some("bing.com".into()),
        })
    );
}

#[test]
fn sing_box_imports_snell_v6() {
    let nodes = parse_json_subscription(
        json(
            r#"{"outbounds":[
              {"type":"snell","tag":"hk-snell","server":"47.243.190.87","server_port":27081,"psk":"secret","version":6,"reuse":true,"mode":""}
            ]}"#,
        ),
        None,
    )
    .unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].name, "hk-snell");
    assert_eq!(nodes[0].protocol(), honk_config::types::NodeProtocol::Snell);
    let snell = nodes[0].snell().unwrap();
    assert_eq!(snell.version, Some(6));
    assert_eq!(snell.reuse, Some(true));
    assert_eq!(snell.mode, None);
}

#[test]
fn sing_box_imports_hysteria2_hop_interval_max() {
    let nodes = parse_json_subscription(
        json(
            r#"{"outbounds":[
              {"type":"hysteria2","tag":"hy2-range","server":"hy2.example","server_ports":["20000:20010"],"hop_interval":"10s","hop_interval_max":"30s","password":"secret","tls":{"enabled":true}}
            ]}"#,
        ),
        None,
    )
    .unwrap();
    let hy2 = nodes[0].hysteria2().unwrap();
    assert_eq!(hy2.hop_interval, Some(10));
    assert_eq!(hy2.hop_interval_max, Some(30));
}

#[test]
fn sing_box_imports_tuic_and_anytls_extended_options() {
    let nodes = parse_json_subscription(
        json(
            r#"{"outbounds":[
              {"type":"tuic","tag":"tuic-quic","server":"tuic.example","server_port":443,"uuid":"11111111-1111-4111-8111-111111111111","password":"secret","udp_relay_mode":"quic","zero_rtt_handshake":true,"heartbeat":"15s","tls":{"enabled":true}},
              {"type":"tuic","tag":"tuic-uos","server":"tuic2.example","server_port":443,"uuid":"11111111-1111-4111-8111-111111111111","password":"secret","udp_over_stream":true,"tls":{"enabled":true}},
              {"type":"anytls","tag":"anytls-ext","server":"anytls.example","server_port":443,"password":"secret","disable_reuse":true,"padding_scheme":["stop=2","0=32-32"],"tls":{"enabled":true}}
            ]}"#,
        ),
        None,
    )
    .unwrap();
    assert_eq!(nodes.len(), 3);
    let t1 = nodes[0].tuic().unwrap();
    assert_eq!(t1.udp_relay_mode.as_deref(), Some("quic"));
    assert!(t1.zero_rtt);
    assert_eq!(t1.heartbeat_interval, Some(15));
    assert!(nodes[1].tuic().unwrap().udp_over_stream);
    assert!(nodes[1].tuic().unwrap().udp_relay_mode.is_none());
    let any = nodes[2].anytls().unwrap();
    assert!(any.disable_reuse);
    assert_eq!(any.padding_scheme.as_deref(), Some("stop=2\n0=32-32"));
}

#[test]
fn sing_box_imports_http_outbound() {
    let nodes = parse_json_subscription(
        json(
            r#"{"outbounds":[
              {"type":"http","tag":"http-out","server":"http.example","server_port":8443,"username":"u","password":"p","version":2,"headers":{"X-Trace":"1"},"tls":{"enabled":true,"server_name":"sni.example","alpn":["h2"]}}
            ]}"#,
        ),
        None,
    )
    .unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].protocol(), NodeProtocol::Http);
    let http = nodes[0].http().unwrap();
    assert_eq!(http.username.as_deref(), Some("u"));
    assert_eq!(http.password.as_deref(), Some("p"));
    assert_eq!(http.http_version.as_deref(), Some("h2"));
    assert_eq!(http.headers.get("x-trace").map(String::as_str), Some("1"));
    assert!(http.tls.enabled);
    assert_eq!(http.tls.sni.as_deref(), Some("sni.example"));
    assert_eq!(http.tls.alpn, ["h2"]);
}

#[test]
fn sing_box_imports_naive_outbound() {
    let nodes = parse_json_subscription(
        json(
            r#"{"outbounds":[
              {"type":"naive","tag":"naive-out","server":"naive.example","server_port":443,"username":"u","password":"p","insecure_concurrency":2,"extra_headers":{"X-Custom":"naive"},"tls":{"enabled":true,"server_name":"sni.example"}}
            ]}"#,
        ),
        None,
    )
    .unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].protocol(), NodeProtocol::Naive);
    let naive = nodes[0].naive().unwrap();
    assert_eq!(naive.username.as_deref(), Some("u"));
    assert_eq!(naive.password.as_deref(), Some("p"));
    assert_eq!(naive.insecure_concurrency, Some(2));
    assert_eq!(
        naive.headers.get("x-custom").map(String::as_str),
        Some("naive")
    );
    assert!(naive.tls.enabled);
    assert_eq!(naive.tls.sni.as_deref(), Some("sni.example"));
    assert!(!naive.udp_over_tcp);

    let uot_nodes = parse_json_subscription(
        json(
            r#"{"outbounds":[
              {"type":"naive","tag":"naive-uot","server":"naive.example","server_port":443,"udp_over_tcp":true,"tls":{"enabled":true}}
            ]}"#,
        ),
        None,
    )
    .unwrap();
    assert!(uot_nodes[0].naive().unwrap().udp_over_tcp);
}

#[test]
fn sing_box_imports_shadowtls_outbound() {
    let nodes = parse_json_subscription(
        json(
            r#"{"outbounds":[
              {"type":"shadowtls","tag":"st-out","server":"st.example","server_port":443,"version":3,"password":"secret","strict_mode":true,"tls":{"enabled":true,"server_name":"decoy.example"}}
            ]}"#,
        ),
        None,
    )
    .unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].protocol(), NodeProtocol::ShadowTls);
    let st = nodes[0].shadow_tls().unwrap();
    assert_eq!(st.version, Some(3));
    assert_eq!(st.password.as_deref(), Some("secret"));
    assert!(st.strict_mode);
    assert!(st.tls.enabled);
    assert_eq!(st.tls.sni.as_deref(), Some("decoy.example"));
}

#[test]
fn sing_box_imports_wireguard_top_level_and_peers() {
    let nodes = parse_json_subscription(
        json(
            r#"{"outbounds":[
              {
                "type":"wireguard",
                "tag":"wg-flat",
                "server":"198.51.100.1",
                "server_port":51820,
                "local_address":["10.0.0.2/32"],
                "private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "peer_public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                "mtu":1420,
                "reserved":[1,2,3]
              },
              {
                "type":"wireguard",
                "tag":"wg-peers",
                "address":["172.16.0.2/32","fd00::2/128"],
                "private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "mtu":1280,
                "peers":[{
                  "address":"198.51.100.2",
                  "port":2408,
                  "public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                  "pre_shared_key":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                  "reserved":"AQID",
                  "persistent_keepalive_interval":30
                }]
              }
            ]}"#,
        ),
        None,
    )
    .unwrap();
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].protocol(), NodeProtocol::WireGuard);
    assert_eq!(nodes[0].wireguard().unwrap().reserved, Some([1, 2, 3]));
    assert_eq!(nodes[0].wireguard().unwrap().mtu, Some(1420));

    assert_eq!(nodes[1].protocol(), NodeProtocol::WireGuard);
    assert_eq!(nodes[1].host(), "198.51.100.2");
    assert_eq!(nodes[1].port, 2408);
    let peer_wg = nodes[1].wireguard().unwrap();
    assert_eq!(peer_wg.reserved, Some([1, 2, 3]));
    assert_eq!(peer_wg.persistent_keepalive, Some(30));
    assert_eq!(
        peer_wg.local_address,
        vec!["172.16.0.2/32".to_string(), "fd00::2/128".to_string()]
    );

    assert!(
        parse_json_subscription(
            json(
                r#"{"outbounds":[
                  {
                    "type":"wireguard",
                    "tag":"wg-multi-peers",
                    "local_address":["10.0.0.2/32"],
                    "private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "peers":[
                      {"address":"198.51.100.2","port":2408,"public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="},
                      {"address":"198.51.100.3","port":2409,"public_key":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="}
                    ]
                  }
                ]}"#,
            ),
            None,
        )
        .is_err()
    );
}

#[test]
fn parses_sing_box_masque_client_endpoints() {
    let nodes = parse_json_subscription(
        json(
            r#"{
              "endpoints": [
                {
                  "type": "masque-client",
                  "tag": "masque-ep",
                  "server": "198.51.100.10",
                  "server_port": 8443,
                  "username": "alice",
                  "password": "secret",
                  "uri": "https://proxy.example:8443/.well-known/masque/ip/*/*/",
                  "local_address": ["10.0.0.2/32", "fd00::2/128"],
                  "mtu": 1400,
                  "version": 2,
                  "disable_version_fallback": true,
                  "congestion_control": "bbr",
                  "tls": { "enabled": true, "server_name": "proxy.example", "insecure": true }
                },
                {
                  "type": "masque-client",
                  "tag": "masque-http",
                  "uri": "http://127.0.0.1:8080/custom/masque",
                  "version": 1,
                  "local_address": ["10.0.1.2/32"]
                }
              ]
            }"#,
        ),
        None,
    )
    .unwrap();
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].protocol(), NodeProtocol::Masque);
    let m0 = nodes[0].masque().unwrap();
    assert_eq!(nodes[0].host(), "198.51.100.10");
    assert_eq!(nodes[0].port, 8443);
    assert_eq!(m0.username.as_deref(), Some("alice"));
    assert_eq!(m0.password.as_deref(), Some("secret"));
    assert_eq!(m0.version, Some(2));
    assert!(m0.disable_version_fallback);
    assert_eq!(m0.mtu, Some(1400));
    assert_eq!(m0.congestion.as_deref(), Some("bbr"));
    assert!(m0.tls.enabled);
    assert_eq!(m0.tls.sni.as_deref(), Some("proxy.example"));

    assert_eq!(nodes[1].protocol(), NodeProtocol::Masque);
    assert_eq!(nodes[1].host(), "127.0.0.1");
    assert_eq!(nodes[1].port, 8080);
    let m1 = nodes[1].masque().unwrap();
    assert!(!m1.tls.enabled);
    assert_eq!(m1.version, Some(1));
    assert_eq!(m1.path.as_deref(), Some("/custom/masque"));
}

#[test]
fn sing_box_imports_phase_2_3b_options() {
    let nodes = parse_json_subscription(
        json(
            r#"{
              "outbounds": [
                {
                  "type": "vmess",
                  "tag": "vmess-ext",
                  "server": "vmess.example",
                  "server_port": 443,
                  "uuid": "11111111-1111-4111-8111-111111111111",
                  "global_padding": true,
                  "authenticated_length": true,
                  "packet_encoding": "packetaddr",
                  "multiplex": {
                    "enabled": true,
                    "protocol": "h2mux",
                    "padding": true,
                    "brutal": { "enabled": true, "up_mbps": 100, "down_mbps": 200 }
                  },
                  "tls": { "enabled": true }
                },
                {
                  "type": "vless",
                  "tag": "vless-pa",
                  "server": "vless.example",
                  "server_port": 443,
                  "uuid": "22222222-2222-4222-8222-222222222222",
                  "packet_encoding": "packetaddr",
                  "tls": { "enabled": true }
                },
                {
                  "type": "hysteria2",
                  "tag": "hy2-gecko",
                  "server": "hy2.example",
                  "server_port": 443,
                  "password": "secret",
                  "bbr_profile": "aggressive",
                  "obfs": {
                    "type": "gecko",
                    "password": "gecko-secret",
                    "min_packet_size": 400,
                    "max_packet_size": 1000
                  },
                  "tls": { "enabled": true }
                }
              ]
            }"#,
        ),
        None,
    )
    .unwrap();
    assert_eq!(nodes.len(), 3);
    let vm = nodes[0].vmess().unwrap();
    assert!(vm.global_padding);
    assert!(vm.authenticated_length);
    assert_eq!(vm.packet_encoding.as_deref(), Some("packetaddr"));
    assert!(vm.multiplex.brutal.enabled);
    assert_eq!(vm.multiplex.brutal.up_mbps, 100);
    assert_eq!(vm.multiplex.brutal.down_mbps, 200);

    let vl = nodes[1].vless().unwrap();
    assert_eq!(
        vl.udp_encoding,
        honk_config::node::VlessUdpEncoding::PacketAddr
    );

    let hy = nodes[2].hysteria2().unwrap();
    assert_eq!(hy.bbr_profile.as_deref(), Some("aggressive"));
    assert_eq!(hy.obfs_kind(), Some("gecko"));
    assert_eq!(hy.obfs_gecko_min_packet_size, Some(400));
    assert_eq!(hy.obfs_gecko_max_packet_size, Some(1000));
}

#[test]
fn sing_box_json_imports_phase23c_tls_client_options() {
    let nodes = parse_json_subscription(
        json(
            r#"{
          "outbounds": [
            {
              "type": "trojan",
              "tag": "trojan-tls-full",
              "server": "trojan.example",
              "server_port": 443,
              "password": "secret",
              "tls": {
                "enabled": true,
                "server_name": "cdn.example",
                "disable_sni": true,
                "min_version": "1.2",
                "max_version": "1.3",
                "cipher_suites": ["TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256"],
                "certificate": ["-----BEGIN CERTIFICATE-----", "AAAA", "-----END CERTIFICATE-----"],
                "client_certificate": "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----",
                "client_key": "-----BEGIN PRIVATE KEY-----\nCCCC\n-----END PRIVATE KEY-----",
                "utls": {
                  "enabled": true,
                  "fingerprint": "firefox"
                }
              }
            }
          ]
        }"#,
        ),
        None,
    )
    .unwrap();
    assert_eq!(nodes.len(), 1);
    let tls = nodes[0].tls().unwrap();
    assert!(tls.enabled);
    assert!(tls.disable_sni);
    assert_eq!(tls.sni.as_deref(), Some("cdn.example"));
    assert_eq!(tls.min_version.as_deref(), Some("1.2"));
    assert_eq!(tls.max_version.as_deref(), Some("1.3"));
    assert_eq!(
        tls.cipher_suites,
        vec![
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            "TLS_AES_128_GCM_SHA256"
        ]
    );
    assert_eq!(tls.certificate.len(), 3);
    assert_eq!(tls.client_certificate.len(), 1);
    assert_eq!(tls.client_key.len(), 1);
    assert_eq!(tls.utls_fingerprint.as_deref(), Some("firefox"));
}
