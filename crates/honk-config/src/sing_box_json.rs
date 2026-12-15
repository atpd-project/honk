//! Adapter translating native sing-box JSON into canonical `honk-config` JSON.

use std::collections::HashSet;

use serde_json::{Map, Value};

use crate::dns::{
    DnsCond, DnsDomainMatcher, DnsRequestAction, DnsRequestRule, DnsResponseAction, DnsResponseRule,
};

/// Returns `true` when `value` looks like a sing-box JSON root document rather
/// than canonical `honk` JSON (`nodes` / `routing`).
pub(crate) fn is_sing_box_root(value: &Value) -> bool {
    let Some(obj) = value.as_object() else {
        return false;
    };
    if obj.contains_key("nodes") || obj.contains_key("routing") {
        return false;
    }
    obj.contains_key("outbounds")
        || obj.contains_key("route")
        || obj.contains_key("inbounds")
        || obj.contains_key("endpoints")
        || obj
            .get("dns")
            .and_then(Value::as_object)
            .is_some_and(|dns| dns.contains_key("servers"))
        || (obj.contains_key("log") && !obj.contains_key("global"))
}

/// Convert a parsed sing-box JSON value into canonical `honk` JSON value so
/// [`crate::config::ConfigSeed`] and `RawNodeSeed` validate everything uniformly.
pub(crate) fn translate_root(value: Value) -> Result<Value, &'static str> {
    let Value::Object(mut root) = value else {
        return Err("expected a JSON configuration object");
    };

    let mut out = Map::new();

    // Preserve any honk-specific extensions if supplied alongside sing-box keys.
    let mut global = match root.remove("global") {
        Some(Value::Object(map)) => map,
        Some(_) => return Err("global must be a JSON object"),
        None => Map::new(),
    };
    if let Some(log) = root.remove("log") {
        translate_log(log, &mut global)?;
    }

    if let Some(subscriptions) = root.remove("subscriptions") {
        out.insert("subscriptions".to_owned(), subscriptions);
    }
    if let Some(assets) = root.remove("assets") {
        out.insert("assets".to_owned(), assets);
    }
    let mut tailscales = match root.remove("tailscales") {
        Some(Value::Array(arr)) => arr,
        Some(_) => return Err("tailscales must be an array"),
        None => Vec::new(),
    };

    if let Some(experimental) = root.remove("experimental") {
        out.insert("experimental".to_owned(), experimental);
    }

    if let Some(inbounds) = root.remove("inbounds") {
        out.insert("inbounds".to_owned(), translate_inbounds(inbounds)?);
    }

    if let Some(endpoints) = root.remove("endpoints") {
        let (ep_list, ts_list) = translate_endpoints(endpoints)?;
        tailscales.extend(ts_list);
        out.insert("endpoints".to_owned(), Value::Array(ep_list));
    }

    if let Some(outbounds) = root.remove("outbounds") {
        let (nodes, groups) = translate_outbounds(outbounds)?;
        out.insert("nodes".to_owned(), Value::Array(nodes));
        out.insert("groups".to_owned(), Value::Array(groups));
    }

    if let Some(route) = root.remove("route") {
        out.insert("routing".to_owned(), translate_route(route, &mut global)?);
    }

    if let Some(dns) = root.remove("dns") {
        out.insert("dns".to_owned(), translate_dns(dns)?);
    }

    if !tailscales.is_empty() {
        out.insert("tailscales".to_owned(), Value::Array(tailscales));
    }
    if !global.is_empty() {
        out.insert("global".to_owned(), Value::Object(global));
    }

    Ok(Value::Object(out))
}

fn translate_log(log: Value, global: &mut Map<String, Value>) -> Result<(), &'static str> {
    let Value::Object(map) = log else {
        return Err("log must be a JSON object");
    };
    if let Some(level) = map.get("level").and_then(Value::as_str)
        && !global.contains_key("log_level")
    {
        let normalized = level.trim().to_ascii_lowercase();
        let mapped = match normalized.as_str() {
            "trace" => "trace",
            "debug" => "debug",
            "info" => "info",
            "warn" | "warning" => "warn",
            "error" | "fatal" | "panic" => "error",
            other => other,
        };
        global.insert("log_level".to_owned(), Value::String(mapped.to_owned()));
    }
    if let Some(output) = map.get("output").and_then(Value::as_str)
        && !output.is_empty()
        && !global.contains_key("log_file")
    {
        global.insert("log_file".to_owned(), Value::String(output.to_owned()));
    }
    Ok(())
}

fn translate_inbounds(value: Value) -> Result<Value, &'static str> {
    let Value::Array(items) = value else {
        return Err("inbounds must be a JSON array");
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Value::Object(mut obj) = item else {
            return Err("inbound entry must be a JSON object");
        };
        // Canonical honk InboundConfig already has `name`, `type`, `listen` ("ip:port").
        if obj.contains_key("name") && !obj.contains_key("tag") && !obj.contains_key("listen_port")
        {
            out.push(Value::Object(obj));
            continue;
        }
        let kind = obj
            .get("type")
            .and_then(Value::as_str)
            .ok_or("inbound type is required")?
            .to_ascii_lowercase();
        let name = obj
            .remove("tag")
            .or_else(|| obj.remove("name"))
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| kind.clone());
        let listen = match (
            obj.remove("listen")
                .and_then(|v| v.as_str().map(str::to_owned)),
            obj.remove("listen_port").and_then(|v| v.as_u64()),
        ) {
            (Some(addr), Some(port)) => format_host_port(&addr, port as u16),
            (None, Some(port)) => format!(":::{port}").replacen(":::", "[::]:", 1),
            (Some(addr), None) => addr,
            (None, None) => return Err("inbound listen address is required"),
        };

        let mut mapped = Map::new();
        mapped.insert("name".to_owned(), Value::String(name));
        mapped.insert(
            "type".to_owned(),
            Value::String(match kind.as_str() {
                "socks" | "socks5" | "http" | "mixed" => "mixed".to_owned(),
                "shadowsocks" | "ss" => "ss".to_owned(),
                "hy2" | "hysteria2" => "hysteria2".to_owned(),
                "shadow-tls" | "shadowtls" => "shadowtls".to_owned(),
                _ => kind.clone(),
            }),
        );
        mapped.insert("listen".to_owned(), Value::String(listen));

        for key in [
            "username",
            "password",
            "method",
            "uuid",
            "flow",
            "version",
            "snell_mode",
            "handshake_dest",
            "inner_dest",
            "udp",
        ] {
            if let Some(v) = obj.remove(key) {
                mapped.insert(key.to_owned(), v);
            }
        }
        if !mapped.contains_key("handshake_dest")
            && let Some(hs) = obj.remove("handshake")
            && let Some(server) = hs.get("server").and_then(Value::as_str)
        {
            let port = hs.get("server_port").and_then(Value::as_u64).unwrap_or(443) as u16;
            mapped.insert(
                "handshake_dest".to_owned(),
                Value::String(format_host_port(server, port)),
            );
        }
        if let Some(Value::Array(users)) = obj.remove("users") {
            let mut mapped_users = Vec::with_capacity(users.len());
            for (idx, u) in users.into_iter().enumerate() {
                if let Some(uobj) = u.as_object() {
                    let uname = uobj
                        .get("name")
                        .or_else(|| uobj.get("username"))
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .unwrap_or_else(|| format!("user_{idx}"));
                    let cred = uobj
                        .get("credential")
                        .or_else(|| uobj.get("uuid"))
                        .or_else(|| uobj.get("password"))
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let mut user = Map::new();
                    user.insert("name".to_owned(), Value::String(uname));
                    user.insert("credential".to_owned(), Value::String(cred));
                    if let Some(flow) = uobj.get("flow") {
                        user.insert("flow".to_owned(), flow.clone());
                    }
                    mapped_users.push(Value::Object(user));
                }
            }
            if !mapped_users.is_empty() {
                mapped.insert("users".to_owned(), Value::Array(mapped_users));
            }
        }
        if let Some(Value::Object(mut tls)) = obj.remove("tls") {
            if let Some(cert) = tls.remove("certificate_path") {
                mapped.insert("tls_cert".to_owned(), cert);
            }
            if let Some(key) = tls.remove("key_path") {
                mapped.insert("tls_key".to_owned(), key);
            }
            if let Some(sni) = tls.remove("server_name") {
                mapped.insert("reality_server_names".to_owned(), Value::Array(vec![sni]));
            }
            if let Some(Value::Object(mut reality)) = tls.remove("reality") {
                if let Some(hs) = reality.remove("handshake")
                    && let Some(server) = hs.get("server").and_then(Value::as_str)
                {
                    let port = hs.get("server_port").and_then(Value::as_u64).unwrap_or(443) as u16;
                    mapped.insert(
                        "reality_dest".to_owned(),
                        Value::String(format_host_port(server, port)),
                    );
                }
                if let Some(pk) = reality.remove("private_key") {
                    mapped.insert("reality_private_key".to_owned(), pk);
                }
                if let Some(sids) = reality.remove("short_id") {
                    mapped.insert("reality_short_ids".to_owned(), as_string_array(sids));
                }
            }
        }
        out.push(Value::Object(mapped));
    }
    Ok(Value::Array(out))
}

fn translate_endpoints(value: Value) -> Result<(Vec<Value>, Vec<Value>), &'static str> {
    let Value::Array(items) = value else {
        return Err("endpoints must be a JSON array");
    };
    let mut endpoints = Vec::new();
    let mut tailscales = Vec::new();
    for item in items {
        let Value::Object(mut obj) = item else {
            return Err("endpoint entry must be a JSON object");
        };
        let kind = obj
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("wireguard")
            .to_ascii_lowercase();
        if kind == "tailscale" {
            if let Some(tag) = obj.remove("tag") {
                obj.entry("name").or_insert(tag);
            }
            obj.remove("type");
            tailscales.push(Value::Object(obj));
            continue;
        }
        if let Some(tag) = obj.remove("tag") {
            obj.entry("name").or_insert(tag);
        }
        if !obj.contains_key("listen")
            && let Some(port) = obj.remove("listen_port").and_then(|v| v.as_u64())
        {
            obj.insert(
                "listen".to_owned(),
                Value::String(format!("0.0.0.0:{port}")),
            );
        }
        if let Some(addr) = obj.remove("address") {
            obj.entry("local_address")
                .or_insert_with(|| as_string_array(addr));
        }
        if let Some(Value::Object(tls)) = obj.remove("tls") {
            if let Some(cert) = tls.get("certificate_path") {
                obj.entry("tls_cert").or_insert_with(|| cert.clone());
            }
            if let Some(key) = tls.get("key_path") {
                obj.entry("tls_key").or_insert_with(|| key.clone());
            }
        }
        endpoints.push(Value::Object(obj));
    }
    Ok((endpoints, tailscales))
}

fn translate_outbounds(value: Value) -> Result<(Vec<Value>, Vec<Value>), &'static str> {
    let Value::Array(items) = value else {
        return Err("outbounds must be a JSON array");
    };

    let mut group_tags = HashSet::new();
    let mut proxy_tags = HashSet::new();
    let mut raw_objects = Vec::with_capacity(items.len());
    for item in items {
        let Value::Object(obj) = item else {
            return Err("outbound entry must be a JSON object");
        };
        let kind = obj
            .get("type")
            .and_then(Value::as_str)
            .ok_or("outbound type is required")?
            .to_ascii_lowercase();
        let tag = obj
            .get("tag")
            .or_else(|| obj.get("name"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        if is_group_type(&kind) {
            if !tag.is_empty() {
                group_tags.insert(tag);
            }
        } else if !matches!(kind.as_str(), "direct" | "block" | "dns") && !tag.is_empty() {
            proxy_tags.insert(tag);
        }
        raw_objects.push((kind, obj));
    }

    let mut nodes = Vec::new();
    let mut groups = Vec::new();
    for (kind, mut obj) in raw_objects {
        if matches!(kind.as_str(), "direct" | "block" | "dns") {
            continue;
        }
        if is_group_type(&kind) {
            groups.push(translate_group(kind, obj, &group_tags)?);
            continue;
        }
        nodes.push(translate_node(kind, &mut obj)?);
    }

    let _ = proxy_tags;
    Ok((nodes, groups))
}

fn is_group_type(kind: &str) -> bool {
    matches!(
        kind,
        "selector" | "select" | "urltest" | "loadbalance" | "roundrobin" | "fallback" | "score"
    )
}

fn translate_group(
    kind: String,
    mut obj: Map<String, Value>,
    group_tags: &HashSet<String>,
) -> Result<Value, &'static str> {
    let name = obj
        .remove("tag")
        .or_else(|| obj.remove("name"))
        .and_then(|v| v.as_str().map(str::to_owned))
        .ok_or("group tag is required")?;

    let policy = match kind.as_str() {
        "selector" | "select" => "selector",
        "urltest" => "urltest",
        "loadbalance" | "roundrobin" => "loadbalance",
        "fallback" => "fallback",
        "score" => "score",
        _ => "selector",
    };

    let mut subgroups = Vec::new();
    let mut node_names = Vec::new();
    if let Some(Value::Array(members)) = obj.remove("outbounds") {
        for member in members {
            if let Some(tag) = member.as_str() {
                if group_tags.contains(tag) {
                    subgroups.push(tag.to_owned());
                } else {
                    node_names.push(tag.to_owned());
                }
            }
        }
    }

    let mut filters = Vec::new();
    if let Some(existing) = obj.remove("filters").or_else(|| obj.remove("filter")) {
        match existing {
            Value::Array(arr) => {
                for v in arr {
                    if let Some(s) = v.as_str() {
                        filters.push(s.to_owned());
                    }
                }
            }
            Value::String(s) => filters.push(s),
            _ => {}
        }
    }
    if !node_names.is_empty() {
        let escaped: Vec<String> = node_names.iter().map(|n| quote_filter_arg(n)).collect();
        filters.push(format!("name({})", escaped.join(", ")));
    }

    let mut group = Map::new();
    group.insert("name".to_owned(), Value::String(name));
    group.insert("policy".to_owned(), Value::String(policy.to_owned()));
    if !filters.is_empty() {
        group.insert(
            "filters".to_owned(),
            Value::Array(filters.into_iter().map(Value::String).collect()),
        );
    }
    if !subgroups.is_empty() {
        group.insert(
            "groups".to_owned(),
            Value::Array(subgroups.into_iter().map(Value::String).collect()),
        );
    }
    if let Some(default) = obj.remove("default") {
        group.insert("default".to_owned(), default);
    }
    if let Some(final_out) = obj.remove("final").or_else(|| obj.remove("final_outbound")) {
        group.insert("final_outbound".to_owned(), final_out);
    }
    if let Some(exit) = obj.remove("exit") {
        group.insert("exit".to_owned(), exit);
    }
    if let Some(url) = obj.remove("url").or_else(|| obj.remove("check_url")) {
        group.insert("check_url".to_owned(), url);
    }
    if let Some(interval) = obj
        .remove("interval")
        .or_else(|| obj.remove("check_interval"))
        && let Some(secs) = parse_duration_secs(&interval)
    {
        group.insert("check_interval".to_owned(), Value::Number(secs.into()));
    }
    if let Some(tolerance) = obj.remove("tolerance") {
        group.insert("tolerance".to_owned(), tolerance);
    }
    if let Some(idle) = obj.remove("idle_timeout")
        && let Some(secs) = parse_duration_secs(&idle)
    {
        group.insert("idle_timeout".to_owned(), Value::Number(secs.into()));
    }
    if let Some(interrupt) = obj
        .remove("interrupt_exist_connections")
        .or_else(|| obj.remove("interrupt_connections"))
    {
        group.insert("interrupt_connections".to_owned(), interrupt);
    }
    if let Some(icon) = obj.remove("icon") {
        group.insert("icon".to_owned(), icon);
    }
    Ok(Value::Object(group))
}

fn translate_node(kind: String, obj: &mut Map<String, Value>) -> Result<Value, &'static str> {
    let mut node = Map::new();
    let name = obj
        .remove("tag")
        .or_else(|| obj.remove("name"))
        .and_then(|v| v.as_str().map(str::to_owned))
        .ok_or("outbound tag is required")?;
    let protocol = match kind.as_str() {
        "shadowsocks" | "ss" => "ss",
        "socks" | "socks5" => "socks5",
        "hysteria2" | "hy2" => "hysteria2",
        "shadow-tls" | "shadowtls" => "shadowtls",
        "masque-client" | "masque" => "masque",
        other => other,
    };

    node.insert("name".to_owned(), Value::String(name));
    node.insert("protocol".to_owned(), Value::String(protocol.to_owned()));
    node.insert(
        "address".to_owned(),
        obj.remove("server")
            .or_else(|| obj.remove("address"))
            .unwrap_or_else(|| Value::String(String::new())),
    );
    let port = obj
        .remove("server_port")
        .or_else(|| obj.remove("port"))
        .unwrap_or_else(|| Value::Number(0.into()));
    node.insert("port".to_owned(), port);

    if let Some(mark) = obj.remove("routing_mark").or_else(|| obj.remove("mark")) {
        node.insert("mark".to_owned(), mark);
    }

    // TLS options
    if let Some(Value::Object(mut tls)) = obj.remove("tls") {
        if let Some(enabled) = tls.remove("enabled") {
            node.insert("tls".to_owned(), enabled);
        }
        if let Some(sni) = tls.remove("server_name") {
            node.insert("sni".to_owned(), sni);
        }
        if let Some(alpn) = tls.remove("alpn") {
            node.insert("tls_alpn".to_owned(), as_string_array(alpn));
        }
        if let Some(insecure) = tls.remove("insecure") {
            node.insert("skip_cert_verify".to_owned(), insecure);
        }
        if let Some(pin) = tls.remove("certificate_public_key_sha256") {
            node.insert("tls_pin_sha256".to_owned(), pin);
        }
        if let Some(Value::Object(mut ech)) = tls.remove("ech") {
            if let Some(enabled) = ech.remove("enabled") {
                node.insert("ech_enabled".to_owned(), enabled);
            }
            if let Some(cfg) = ech.remove("config") {
                let text = match cfg {
                    Value::Array(lines) => lines
                        .into_iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect::<Vec<_>>()
                        .join("\n"),
                    other => other.as_str().unwrap_or_default().to_owned(),
                };
                if !text.is_empty() {
                    node.insert("ech_config".to_owned(), Value::String(text));
                }
            }
            if let Some(path) = ech.remove("config_path") {
                node.insert("ech_config_path".to_owned(), path);
            }
        }
        if let Some(Value::Object(mut reality)) = tls.remove("reality") {
            let enabled = reality
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            if enabled {
                if let Some(pk) = reality.remove("public_key") {
                    node.insert("reality_public_key".to_owned(), pk);
                }
                if let Some(sid) = reality.remove("short_id") {
                    node.insert("reality_short_id".to_owned(), sid);
                }
            }
        }
    }

    // Stream transport
    if let Some(Value::Object(mut transport)) = obj.remove("transport") {
        let tkind = transport
            .remove("type")
            .and_then(|v| v.as_str().map(|s| s.to_ascii_lowercase()))
            .unwrap_or_else(|| "tcp".to_owned());
        node.insert("transport".to_owned(), Value::String(tkind.clone()));
        match tkind.as_str() {
            "ws" => {
                if let Some(path) = transport.remove("path") {
                    node.insert("ws_path".to_owned(), path);
                }
                if let Some(headers) = transport.remove("headers") {
                    if let Some(host) = headers
                        .as_object()
                        .and_then(|m| m.get("Host").or_else(|| m.get("host")))
                    {
                        node.insert("ws_host".to_owned(), host.clone());
                    }
                    node.insert("ws_headers".to_owned(), headers);
                }
                if let Some(ed) = transport.remove("max_early_data") {
                    node.insert("ws_max_early_data".to_owned(), ed);
                }
                if let Some(edh) = transport.remove("early_data_header_name") {
                    node.insert("ws_early_data_header".to_owned(), edh);
                }
            }
            "grpc" => {
                if let Some(svc) = transport.remove("service_name") {
                    node.insert("grpc_service".to_owned(), svc);
                }
            }
            "http" => {
                if let Some(path) = transport.remove("path") {
                    node.insert("ws_path".to_owned(), path);
                }
                if let Some(host) = transport.remove("host")
                    && let Some(first) = host.as_array().and_then(|a| a.first()).or(Some(&host))
                    && let Some(s) = first.as_str()
                {
                    node.insert("ws_host".to_owned(), Value::String(s.to_owned()));
                }
                if let Some(headers) = transport.remove("headers") {
                    node.insert("http_headers".to_owned(), headers);
                }
            }
            "httpupgrade" => {
                if let Some(path) = transport.remove("path") {
                    node.insert("ws_path".to_owned(), path);
                }
                if let Some(host) = transport.remove("host") {
                    node.insert("ws_host".to_owned(), host);
                }
                if let Some(headers) = transport.remove("headers") {
                    node.insert("ws_headers".to_owned(), headers);
                }
            }
            "xhttp" | "splithttp" => {
                node.insert("xhttp".to_owned(), Value::Object(transport));
            }
            _ => {}
        }
    }

    if let Some(mux) = obj.remove("multiplex") {
        node.insert("multiplex".to_owned(), mux);
    }
    if let Some(pe) = obj.remove("packet_encoding") {
        node.insert("packet_encoding".to_owned(), pe);
    }
    if let Some(uot) = obj.remove("udp_over_tcp") {
        let enabled = match uot {
            Value::Bool(b) => b,
            Value::Object(ref m) => m.get("enabled").and_then(Value::as_bool).unwrap_or(true),
            _ => false,
        };
        node.insert("udp_over_tcp".to_owned(), Value::Bool(enabled));
    }
    if let Some(net) = obj.remove("network") {
        node.insert("network".to_owned(), net);
    }

    match protocol {
        "ss" => {
            if let Some(m) = obj.remove("method") {
                node.insert("encryption".to_owned(), m);
            }
            if let Some(p) = obj.remove("password") {
                node.insert("password".to_owned(), p);
            }
            if let Some(plugin) = obj.remove("plugin") {
                node.insert("plugin".to_owned(), plugin);
            }
            if let Some(opts) = obj.remove("plugin_opts") {
                node.insert("plugin_opts".to_owned(), opts);
            }
        }
        "vmess" => {
            if let Some(uuid) = obj.remove("uuid") {
                node.insert("username".to_owned(), uuid);
            }
            if let Some(sec) = obj.remove("security") {
                node.insert("encryption".to_owned(), sec);
            }
        }
        "vless" => {
            if let Some(uuid) = obj.remove("uuid") {
                node.insert("username".to_owned(), uuid);
            }
            if let Some(flow) = obj.remove("flow") {
                node.insert("flow".to_owned(), flow);
            }
            if let Some(xhttp) = obj.remove("xhttp") {
                node.insert("xhttp".to_owned(), xhttp);
            }
        }
        "trojan" => {
            if let Some(p) = obj.remove("password") {
                node.insert("password".to_owned(), p);
            }
            if let Some(ss) = obj.remove("ss_opts") {
                if let Some(m) = ss.get("method") {
                    node.insert("trojan_ss_method".to_owned(), m.clone());
                }
                if let Some(p) = ss.get("password") {
                    node.insert("trojan_ss_password".to_owned(), p.clone());
                }
            }
        }
        "socks5" => {
            if let Some(ver) = obj.remove("version") {
                node.insert("socks_version".to_owned(), ver);
            }
            if let Some(u) = obj.remove("username") {
                node.insert("username".to_owned(), u);
            }
            if let Some(p) = obj.remove("password") {
                node.insert("password".to_owned(), p);
            }
        }
        "http" => {
            if let Some(u) = obj.remove("username") {
                node.insert("username".to_owned(), u);
            }
            if let Some(p) = obj.remove("password") {
                node.insert("password".to_owned(), p);
            }
            if let Some(h) = obj.remove("headers") {
                node.insert("http_headers".to_owned(), h);
            }
        }
        "hysteria2" => {
            if let Some(p) = obj.remove("password") {
                node.insert("hy2_auth".to_owned(), p);
            }
            if let Some(Value::Object(obfs)) = obj.remove("obfs") {
                let kind = obfs
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("salamander");
                let pwd = obfs
                    .get("password")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if !pwd.is_empty() {
                    node.insert(
                        "hy2_obfs".to_owned(),
                        Value::String(format!("{kind}:{pwd}")),
                    );
                }
            }
            if let Some(up) = obj.remove("up_mbps") {
                node.insert("hy2_up_mbps".to_owned(), up);
            }
            if let Some(down) = obj.remove("down_mbps") {
                node.insert("hy2_down_mbps".to_owned(), down);
            }
            if let Some(ports) = obj.remove("server_ports") {
                let text = match ports {
                    Value::Array(arr) => arr
                        .into_iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect::<Vec<_>>()
                        .join(","),
                    other => other.as_str().unwrap_or_default().to_owned(),
                };
                if !text.is_empty() {
                    node.insert("hy2_port_hopping".to_owned(), Value::String(text));
                }
            }
            if let Some(hi) = obj.remove("hop_interval")
                && let Some(secs) = parse_duration_secs(&hi)
            {
                node.insert("hy2_hop_interval".to_owned(), Value::Number(secs.into()));
            }
        }
        "tuic" => {
            if let Some(u) = obj.remove("uuid") {
                node.insert("tuic_uuid".to_owned(), u);
            }
            if let Some(p) = obj.remove("password") {
                node.insert("tuic_password".to_owned(), p);
            }
            if let Some(cc) = obj.remove("congestion_control") {
                node.insert("tuic_congestion".to_owned(), cc);
            }
            if let Some(mode) = obj.remove("udp_relay_mode") {
                node.insert("tuic_udp_relay_mode".to_owned(), mode);
            }
            if let Some(z) = obj.remove("zero_rtt_handshake") {
                node.insert("tuic_zero_rtt".to_owned(), z);
            }
            if let Some(hb) = obj.remove("heartbeat")
                && let Some(secs) = parse_duration_secs(&hb)
            {
                node.insert(
                    "tuic_heartbeat_interval".to_owned(),
                    Value::Number(secs.into()),
                );
            }
        }
        "anytls" => {
            if let Some(p) = obj.remove("password") {
                node.insert("anytls_password".to_owned(), p);
            }
            if let Some(m) = obj.remove("min_idle_session") {
                node.insert("anytls_min_idle_session".to_owned(), m);
            }
            if let Some(iv) = obj.remove("idle_session_check_interval")
                && let Some(secs) = parse_duration_secs(&iv)
            {
                node.insert(
                    "anytls_idle_session_check_interval".to_owned(),
                    Value::Number(secs.into()),
                );
            }
            if let Some(t) = obj.remove("idle_session_timeout")
                && let Some(secs) = parse_duration_secs(&t)
            {
                node.insert(
                    "anytls_idle_session_timeout".to_owned(),
                    Value::Number(secs.into()),
                );
            }
            if let Some(ps) = obj.remove("padding_scheme") {
                let text = match ps {
                    Value::Array(lines) => lines
                        .into_iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect::<Vec<_>>()
                        .join("\n"),
                    other => other.as_str().unwrap_or_default().to_owned(),
                };
                if !text.is_empty() {
                    node.insert("anytls_padding_scheme".to_owned(), Value::String(text));
                }
            }
        }
        "snell" => {
            if let Some(psk) = obj.remove("psk") {
                node.insert("snell_psk".to_owned(), psk);
            }
            if let Some(v) = obj.remove("version") {
                node.insert("snell_version".to_owned(), v);
            }
            if let Some(c) = obj.remove("cipher") {
                node.insert("snell_cipher".to_owned(), c);
            }
        }
        "naive" => {
            if let Some(u) = obj.remove("username") {
                node.insert("username".to_owned(), u);
            }
            if let Some(p) = obj.remove("password") {
                node.insert("password".to_owned(), p);
            }
            if let Some(ic) = obj.remove("insecure_concurrency") {
                node.insert("naive_insecure_concurrency".to_owned(), ic);
            }
            if let Some(h) = obj.remove("extra_headers") {
                node.insert("naive_headers".to_owned(), h);
            }
        }
        "shadowtls" => {
            if let Some(v) = obj.remove("version") {
                node.insert("shadowtls_version".to_owned(), v);
            }
            if let Some(p) = obj.remove("password") {
                node.insert("password".to_owned(), p);
            }
        }
        "wireguard" => {
            if let Some(pk) = obj.remove("private_key") {
                node.insert("wg_private_key".to_owned(), pk);
            }
            if let Some(pubk) = obj.remove("peer_public_key") {
                node.insert("wg_public_key".to_owned(), pubk);
            }
            if let Some(psk) = obj.remove("pre_shared_key") {
                node.insert("wg_preshared_key".to_owned(), psk);
            }
            if let Some(addr) = obj.remove("local_address") {
                node.insert("wg_local_address".to_owned(), as_string_array(addr));
            }
            if let Some(mtu) = obj.remove("mtu") {
                node.insert("wg_mtu".to_owned(), mtu);
            }
            if let Some(res) = obj.remove("reserved") {
                node.insert("wg_reserved".to_owned(), res);
            }
        }
        "masque" => {
            if let Some(pk) = obj.remove("private_key") {
                node.insert("masque_private_key".to_owned(), pk);
            }
            if let Some(pubk) = obj.remove("peer_public_key") {
                node.insert("masque_peer_public_key".to_owned(), pubk);
            }
            if let Some(addr) = obj.remove("local_address") {
                node.insert("masque_local_address".to_owned(), as_string_array(addr));
            }
            if let Some(mtu) = obj.remove("mtu") {
                node.insert("masque_mtu".to_owned(), mtu);
            }
        }
        "chain" => {
            if let Some(hops) = obj.remove("outbounds").or_else(|| obj.remove("hops")) {
                node.insert("hops".to_owned(), hops);
            }
        }
        _ => {}
    }

    Ok(Value::Object(node))
}

fn translate_route(value: Value, global: &mut Map<String, Value>) -> Result<Value, &'static str> {
    let Value::Object(mut obj) = value else {
        return Err("route must be a JSON object");
    };
    if !global.contains_key("wan_interface") {
        if let Some(iface) = obj.get("default_interface").and_then(Value::as_str)
            && !iface.is_empty()
        {
            global.insert(
                "wan_interface".to_owned(),
                Value::Array(vec![Value::String(iface.to_owned())]),
            );
        } else if obj
            .get("auto_detect_interface")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            global.insert(
                "wan_interface".to_owned(),
                Value::Array(vec![Value::String("auto".to_owned())]),
            );
        }
    }

    let mut routing = Map::new();
    if let Some(final_outbound) = obj.remove("final") {
        routing.insert("default_outbound".to_owned(), final_outbound);
    }
    if let Some(default_mark) = obj.remove("default_mark") {
        routing.insert("default_mark".to_owned(), default_mark);
    }
    if let Some(default_must) = obj.remove("default_must") {
        routing.insert("default_must".to_owned(), default_must);
    }

    let mut rules = Vec::new();
    if let Some(Value::Array(raw_rules)) = obj.remove("rules") {
        for (idx, item) in raw_rules.into_iter().enumerate() {
            let Value::Object(mut r) = item else {
                return Err("route rule must be a JSON object");
            };
            let outbound = match (
                r.remove("outbound")
                    .and_then(|v| v.as_str().map(str::to_owned)),
                r.remove("action")
                    .and_then(|v| v.as_str().map(str::to_owned)),
            ) {
                (Some(out), _) => out,
                (None, Some(act)) if act == "reject" => "block".to_owned(),
                (None, Some(act)) if act == "direct" => "direct".to_owned(),
                (None, Some(act)) if matches!(act.as_str(), "sniff" | "resolve" | "hijack-dns") => {
                    continue;
                }
                _ => continue,
            };

            let invert = r
                .remove("invert")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mut cond = Map::new();
            copy_rule_list(&mut r, &mut cond, "domain", "domain");
            copy_rule_list(&mut r, &mut cond, "domain_suffix", "domain_suffix");
            copy_rule_list(&mut r, &mut cond, "domain_keyword", "domain_keyword");
            copy_rule_list(&mut r, &mut cond, "domain_regex", "domain_regex");
            copy_rule_list(&mut r, &mut cond, "ip_cidr", "ip");
            copy_rule_list(&mut r, &mut cond, "source_ip_cidr", "source_ip");
            copy_rule_list(&mut r, &mut cond, "port", "port");
            copy_rule_list(&mut r, &mut cond, "source_port", "source_port");
            copy_rule_list(&mut r, &mut cond, "protocol", "protocol");
            copy_rule_list(&mut r, &mut cond, "network", "protocol");
            copy_rule_list(&mut r, &mut cond, "process_name", "process_name");
            copy_rule_list(&mut r, &mut cond, "clash_mode", "clash_mode");
            copy_rule_list(&mut r, &mut cond, "dscp", "dscp");
            copy_rule_list(&mut r, &mut cond, "geosite", "geosite");
            copy_rule_list(&mut r, &mut cond, "geoip", "geo_ip");
            if let Some(ip_is_private) = r.remove("ip_is_private").and_then(|v| v.as_bool())
                && ip_is_private
            {
                append_string_list(&mut cond, "geo_ip", vec!["private".to_owned()]);
            }

            let mut rule_out = Map::new();
            let name = r
                .remove("name")
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_else(|| format!("rule_{}", idx + 1));
            rule_out.insert("name".to_owned(), Value::String(name));
            rule_out.insert("outbound".to_owned(), Value::String(outbound));
            if let Some(must) = r.remove("must") {
                rule_out.insert("must".to_owned(), must);
            }
            if let Some(mark) = r.remove("mark") {
                rule_out.insert("mark".to_owned(), mark);
            }
            if invert {
                rule_out.insert("not".to_owned(), Value::Object(cond));
            } else {
                for (k, v) in cond {
                    rule_out.insert(k, v);
                }
            }
            rules.push(Value::Object(rule_out));
        }
    }
    routing.insert("rules".to_owned(), Value::Array(rules));
    Ok(Value::Object(routing))
}

fn translate_dns(value: Value) -> Result<Value, &'static str> {
    let Value::Object(mut obj) = value else {
        return Err("dns must be a JSON object");
    };
    if obj.contains_key("upstream") || obj.contains_key("bind") {
        return Ok(Value::Object(obj));
    }

    let mut dns = Map::new();
    let mut upstreams = Vec::new();
    let mut default_tag = None;
    if let Some(Value::Array(servers)) = obj.remove("servers") {
        for (idx, srv) in servers.into_iter().enumerate() {
            let Value::Object(mut s) = srv else {
                continue;
            };
            let tag = s
                .remove("tag")
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_else(|| format!("dns_{idx}"));
            if default_tag.is_none() {
                default_tag = Some(tag.clone());
            }
            let detour = s
                .remove("detour")
                .and_then(|v| v.as_str().map(str::to_owned))
                .filter(|d| !d.is_empty() && d != "direct");
            let address = if let Some(addr) = s.get("address").and_then(Value::as_str) {
                normalize_dns_address(addr)
            } else {
                build_typed_dns_address(&s)
            };
            let Some((address, protocol)) = address else {
                continue;
            };
            let mut entry = serde_json::Map::new();
            entry.insert("name".to_owned(), Value::String(tag));
            entry.insert("address".to_owned(), Value::String(address));
            entry.insert("protocol".to_owned(), Value::String(protocol.to_owned()));
            if let Some(detour) = detour {
                entry.insert("outbound".to_owned(), Value::String(detour));
            }
            if matches!(protocol, "https" | "h3") {
                if let Some(method) = s.remove("method") {
                    entry.insert("method".to_owned(), method);
                }
                if let Some(Value::Object(raw_headers)) = s.remove("headers") {
                    let mut mapped = Map::new();
                    for (k, v) in raw_headers {
                        if let Some(s_val) = v.as_str() {
                            mapped.insert(k, Value::String(s_val.to_owned()));
                        } else if let Some(arr) = v.as_array()
                            && arr.len() == 1
                            && let Some(first) = arr[0].as_str()
                        {
                            mapped.insert(k, Value::String(first.to_owned()));
                        } else {
                            mapped.insert(k, v);
                        }
                    }
                    entry.insert("headers".to_owned(), Value::Object(mapped));
                }
            }
            upstreams.push(Value::Object(entry));
        }
    }
    dns.insert("upstream".to_owned(), Value::Array(upstreams));

    if let Some(strategy) = obj
        .remove("strategy")
        .and_then(|v| v.as_str().map(str::to_owned))
    {
        let mapped = match strategy.as_str() {
            "prefer_ipv4" => "prefer_ipv4",
            "prefer_ipv6" => "prefer_ipv6",
            "ipv4_only" => "ipv4_only",
            "ipv6_only" => "ipv6_only",
            _ => "prefer_ipv4",
        };
        dns.insert("strategy".to_owned(), Value::String(mapped.to_owned()));
    }
    if let Some(cs) = obj.remove("client_subnet") {
        dns.insert("client_subnet".to_owned(), cs);
    }
    if let Some(bind) = obj.remove("bind") {
        dns.insert("bind".to_owned(), bind);
    }
    if let Some(cache) = obj.remove("cache") {
        dns.insert("cache".to_owned(), cache);
    }

    let mut req_rules = Vec::new();
    let resp_rules: Vec<DnsResponseRule> = Vec::new();
    if let Some(Value::Array(rules)) = obj.remove("rules") {
        for item in rules {
            let Value::Object(mut r) = item else {
                continue;
            };
            let action = match (
                r.remove("server")
                    .and_then(|v| v.as_str().map(str::to_owned)),
                r.remove("action")
                    .and_then(|v| v.as_str().map(str::to_owned)),
            ) {
                (Some(server), _) => DnsRequestAction::Upstream(server),
                (None, Some(act)) if act == "reject" => DnsRequestAction::Reject,
                _ => continue,
            };
            let invert = r
                .remove("invert")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mut matchers = Vec::new();
            for v in take_string_list(&mut r, "domain") {
                matchers.push(DnsDomainMatcher::Full(v));
            }
            for v in take_string_list(&mut r, "domain_suffix") {
                matchers.push(DnsDomainMatcher::Suffix(v));
            }
            for v in take_string_list(&mut r, "domain_keyword") {
                matchers.push(DnsDomainMatcher::Keyword(v));
            }
            for v in take_string_list(&mut r, "domain_regex") {
                matchers.push(DnsDomainMatcher::Regex(v));
            }
            for v in take_string_list(&mut r, "geosite") {
                matchers.push(DnsDomainMatcher::Geosite(v));
            }
            let mut conditions = Vec::new();
            if !matchers.is_empty() {
                conditions.push(DnsCond::Qname {
                    not: invert,
                    matchers,
                });
            }
            let cidrs = take_string_list(&mut r, "source_ip_cidr");
            if !cidrs.is_empty() {
                conditions.push(DnsCond::Sip { not: invert, cidrs });
            }
            let modes = take_string_list(&mut r, "clash_mode");
            if !modes.is_empty() {
                conditions.push(DnsCond::ClashMode {
                    not: invert,
                    names: modes,
                });
            }
            if !conditions.is_empty() {
                req_rules.push(DnsRequestRule { conditions, action });
            }
        }
    }

    let fallback = obj
        .remove("final")
        .and_then(|v| v.as_str().map(str::to_owned))
        .or(default_tag)
        .unwrap_or_else(|| "default".to_owned());

    let routing = serde_json::json!({
        "request": {
            "rules": req_rules,
            "fallback": DnsRequestAction::Upstream(fallback),
        },
        "response": {
            "rules": resp_rules,
            "fallback": DnsResponseAction::Accept,
        }
    });
    dns.insert("routing".to_owned(), routing);
    Ok(Value::Object(dns))
}

fn normalize_dns_address(raw: &str) -> Option<(String, &'static str)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "local" || trimmed == "rcode://success" {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix("udp://") {
        Some((rest.to_owned(), "udp"))
    } else if let Some(rest) = trimmed.strip_prefix("tcp://") {
        Some((rest.to_owned(), "tcp"))
    } else if let Some(rest) = trimmed.strip_prefix("tls://") {
        Some((rest.to_owned(), "tls"))
    } else if trimmed.starts_with("https://") {
        Some((trimmed.to_owned(), "https"))
    } else if let Some(rest) = trimmed.strip_prefix("h3://") {
        Some((format!("https://{rest}"), "h3"))
    } else if let Some(rest) = trimmed.strip_prefix("quic://") {
        Some((rest.to_owned(), "quic"))
    } else {
        Some((trimmed.to_owned(), "udp"))
    }
}

fn build_typed_dns_address(obj: &Map<String, Value>) -> Option<(String, &'static str)> {
    let kind = obj.get("type").and_then(Value::as_str)?;
    let server = obj.get("server").and_then(Value::as_str)?;
    let port = obj.get("server_port").and_then(Value::as_u64);
    let path = obj
        .get("path")
        .and_then(Value::as_str)
        .unwrap_or("/dns-query");
    match kind {
        "udp" => Some((format_host_port(server, port.unwrap_or(53) as u16), "udp")),
        "tcp" => Some((format_host_port(server, port.unwrap_or(53) as u16), "tcp")),
        "tls" => Some((format_host_port(server, port.unwrap_or(853) as u16), "tls")),
        "quic" => Some((format_host_port(server, port.unwrap_or(853) as u16), "quic")),
        "https" => Some((
            format!(
                "https://{}{path}",
                format_host_port(server, port.unwrap_or(443) as u16)
            ),
            "https",
        )),
        "h3" => Some((
            format!(
                "https://{}{path}",
                format_host_port(server, port.unwrap_or(443) as u16)
            ),
            "h3",
        )),
        _ => None,
    }
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn as_string_array(value: Value) -> Value {
    match value {
        Value::Array(arr) => Value::Array(arr),
        Value::String(s) => Value::Array(vec![Value::String(s)]),
        other => Value::Array(vec![other]),
    }
}

fn take_string_list(obj: &mut Map<String, Value>, key: &str) -> Vec<String> {
    let Some(val) = obj.remove(key) else {
        return Vec::new();
    };
    match val {
        Value::Array(arr) => arr
            .into_iter()
            .filter_map(|v| match v {
                Value::String(s) => Some(s),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .collect(),
        Value::String(s) => vec![s],
        Value::Number(n) => vec![n.to_string()],
        _ => Vec::new(),
    }
}

fn copy_rule_list(
    from: &mut Map<String, Value>,
    to: &mut Map<String, Value>,
    src_key: &str,
    dst_key: &str,
) {
    let items = take_string_list(from, src_key);
    if !items.is_empty() {
        append_string_list(to, dst_key, items);
    }
}

fn append_string_list(to: &mut Map<String, Value>, key: &str, items: Vec<String>) {
    let entry = to
        .entry(key.to_owned())
        .or_insert_with(|| Value::Array(Vec::new()));
    if let Value::Array(arr) = entry {
        arr.extend(items.into_iter().map(Value::String));
    }
}

fn quote_filter_arg(name: &str) -> String {
    format!("\"{}\"", name.replace('\\', "\\\\").replace('"', "\\\""))
}

fn parse_duration_secs(value: &Value) -> Option<u64> {
    if let Some(n) = value.as_u64() {
        return Some(n);
    }
    let raw = value.as_str()?.trim();
    if let Ok(n) = raw.parse::<u64>() {
        return Some(n);
    }
    if let Some(ms) = raw.strip_suffix("ms") {
        return ms.trim().parse::<u64>().ok().map(|v| v / 1000);
    }
    if let Some(s) = raw.strip_suffix('s') {
        return s.trim().parse::<u64>().ok();
    }
    if let Some(m) = raw.strip_suffix('m') {
        return m.trim().parse::<u64>().ok().map(|v| v * 60);
    }
    if let Some(h) = raw.strip_suffix('h') {
        return h.trim().parse::<u64>().ok().map(|v| v * 3600);
    }
    None
}
