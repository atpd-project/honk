//! Orthogonal protocol facade and feature-gated registry mirroring
//! `sing-box/protocol/` and `sing-box/include/registry.go`.

pub use honk_adapter::{ProtocolKind, ProtocolRegistry};

#[cfg(unix)]
pub use crate::ebpf;
#[cfg(all(unix, feature = "server"))]
pub use crate::inbound;
#[cfg(all(unix, feature = "tailscale"))]
pub use crate::tailscale;
#[cfg(feature = "server")]
pub use honk_endpoint as endpoint;
pub use honk_outbound as outbound;

/// Build the registry of all inbound, outbound, endpoint, and service types
/// compiled into this binary under the active Cargo features.
pub fn builtin_registry() -> ProtocolRegistry {
    let mut reg = ProtocolRegistry::new();

    // Always-available outbounds
    for name in [
        "direct",
        "block",
        "socks",
        "http",
        "shadowsocks",
        "trojan",
        "hysteria2",
        "tuic",
        "juicity",
        "anytls",
        "naive",
        "snell",
        "selector",
        "urltest",
        "fallback",
    ] {
        let _ = reg.register(ProtocolKind::Outbound, name);
    }

    #[cfg(feature = "rprx")]
    for name in ["vless", "vmess"] {
        let _ = reg.register(ProtocolKind::Outbound, name);
    }

    // Always-available Linux eBPF datapath inbound
    let _ = reg.register(ProtocolKind::Inbound, "ebpf");

    #[cfg(feature = "server")]
    for name in [
        "tun",
        "mixed",
        "direct",
        "redirect",
        "tproxy",
        "shadowsocks",
        "vless",
        "trojan",
        "hysteria2",
        "snell",
    ] {
        let _ = reg.register(ProtocolKind::Inbound, name);
    }

    #[cfg(feature = "server")]
    for name in ["wireguard", "masque"] {
        let _ = reg.register(ProtocolKind::Endpoint, name);
    }

    #[cfg(feature = "tailscale")]
    let _ = reg.register(ProtocolKind::Endpoint, "tailscale");

    #[cfg(feature = "native-api")]
    let _ = reg.register(ProtocolKind::Service, "api");

    #[cfg(feature = "mcp")]
    let _ = reg.register(ProtocolKind::Service, "mcp");

    reg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_registry_reflects_active_features() {
        let reg = builtin_registry();
        assert!(reg.contains(ProtocolKind::Inbound, "ebpf"));
        assert!(reg.contains(ProtocolKind::Outbound, "shadowsocks"));
        assert!(reg.contains(ProtocolKind::Outbound, "hysteria2"));
        #[cfg(feature = "rprx")]
        assert!(reg.contains(ProtocolKind::Outbound, "vless"));
        #[cfg(feature = "native-api")]
        assert!(reg.contains(ProtocolKind::Service, "api"));
        #[cfg(feature = "tailscale")]
        assert!(reg.contains(ProtocolKind::Endpoint, "tailscale"));
    }
}
