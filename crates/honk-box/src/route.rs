#![allow(dead_code)]

//! Transactional Windows system routing & DNS management for Wintun.
//!
//! Uses `iphlpapi.dll` (`GetBestRoute`) to discover the active physical default
//! gateway before installing split default routes (`0.0.0.0/1` + `128.0.0.0/1`),
//! pins `/32` bypass routes for every configured proxy server IP (plus RFC1918
//! LAN subnets) to prevent routing loops, and rolls back / restores every route
//! on failure or `Drop`.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use honk_config::Config;

/// Validate adapter name against a tight character whitelist before passing to
/// `netsh` / Windows system commands.
pub fn validate_adapter_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 64 {
        return Err("adapter name must be 1..=64 characters".to_owned());
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ' '))
    {
        return Err(format!(
            "adapter name '{name}' contains disallowed characters"
        ));
    }
    Ok(())
}

/// Convert an IPv4 CIDR prefix length (`0..=32`) to a dotted subnet mask.
pub fn prefix_to_ipv4_mask(prefix: u8) -> Ipv4Addr {
    let bits: u32 = if prefix == 0 {
        0
    } else {
        !0u32 << (32 - prefix.min(32))
    };
    Ipv4Addr::from(bits)
}

/// Resolve all configured outbound node server addresses to IPv4 addresses
/// before installing default routes, so they can be pinned to the physical
/// gateway to avoid proxy traffic looping back into Wintun.
pub async fn collect_bypass_server_ips(cfg: &Config) -> Vec<Ipv4Addr> {
    let mut ips = BTreeSet::new();
    for node in cfg.nodes() {
        let host = if !node.host.is_empty() {
            node.host.as_str()
        } else {
            node.address.as_str()
        };
        if host.is_empty() {
            continue;
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            if let IpAddr::V4(v4) = ip
                && !v4.is_loopback()
                && !v4.is_unspecified()
            {
                ips.insert(v4);
            }
            continue;
        }
        if let Ok(addrs) = tokio::net::lookup_host((host, node.port)).await {
            for sock in addrs {
                if let IpAddr::V4(v4) = sock.ip()
                    && !v4.is_loopback()
                    && !v4.is_unspecified()
                {
                    ips.insert(v4);
                }
            }
        }
    }
    ips.into_iter().collect()
}

#[cfg(windows)]
mod platform {
    use std::net::Ipv4Addr;
    use std::process::Command;

    use tracing::{info, warn};

    use super::{prefix_to_ipv4_mask, validate_adapter_name};

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct MibIpForwardRow {
        dw_forward_dest: u32,
        dw_forward_mask: u32,
        dw_forward_policy: u32,
        dw_forward_next_hop: u32,
        dw_forward_if_index: u32,
        dw_forward_type: u32,
        dw_forward_proto: u32,
        dw_forward_age: u32,
        dw_forward_next_hop_as: u32,
        dw_forward_metric1: u32,
        dw_forward_metric2: u32,
        dw_forward_metric3: u32,
        dw_forward_metric4: u32,
        dw_forward_metric5: u32,
    }

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetBestRoute(
            dw_dest_addr: u32,
            dw_source_addr: u32,
            p_best_route: *mut MibIpForwardRow,
        ) -> u32;
    }

    #[link(name = "dnsapi")]
    unsafe extern "system" {
        fn DnsFlushResolverCache() -> i32;
    }

    fn flush_dns_resolver_cache() {
        let _ = unsafe { DnsFlushResolverCache() };
    }

    #[derive(Debug, Clone)]
    struct PhysicalGateway {
        gateway: Ipv4Addr,
        if_index: u32,
    }

    fn discover_physical_gateway() -> anyhow::Result<PhysicalGateway> {
        let mut row = MibIpForwardRow::default();
        // Query best route to 1.1.1.1 (network byte order) before Wintun routes exist.
        let dest_nbo = u32::from_ne_bytes([1, 1, 1, 1]);
        let ret = unsafe { GetBestRoute(dest_nbo, 0, &mut row) };
        if ret != 0 {
            anyhow::bail!("GetBestRoute(1.1.1.1) failed with Win32 error {ret}");
        }
        let gw = Ipv4Addr::from(row.dw_forward_next_hop.to_ne_bytes());
        Ok(PhysicalGateway {
            gateway: gw,
            if_index: row.dw_forward_if_index,
        })
    }

    #[derive(Debug, Clone)]
    enum InstalledRoute {
        NetshTun {
            cidr: String,
            adapter: String,
            nexthop: String,
        },
        Bypass {
            dest: String,
            mask: String,
            gateway: String,
            if_index: u32,
        },
    }

    impl InstalledRoute {
        fn remove(&self) {
            match self {
                Self::NetshTun {
                    cidr,
                    adapter,
                    nexthop,
                } => {
                    let _ = Command::new("netsh")
                        .args([
                            "interface",
                            "ipv4",
                            "delete",
                            "route",
                            cidr,
                            adapter,
                            nexthop,
                        ])
                        .status();
                }
                Self::Bypass {
                    dest,
                    mask,
                    gateway,
                    if_index,
                } => {
                    let if_str = if_index.to_string();
                    let _ = Command::new("route")
                        .args(["delete", dest, "mask", mask, gateway, "if", &if_str])
                        .status();
                }
            }
        }
    }

    /// Transactional guard for Windows Wintun IP, DNS, bypass routes, and split
    /// default routes. Automatically cleans up all installed routes on `Drop`.
    pub struct RouteGuard {
        adapter_name: String,
        installed: Vec<InstalledRoute>,
        cleaned: bool,
    }

    impl RouteGuard {
        pub fn apply(
            adapter_name: &str,
            ipv4_addr: Ipv4Addr,
            ipv4_prefix: u8,
            mtu: u16,
            dns_server: Option<Ipv4Addr>,
            auto_route: bool,
            bypass_ips: &[Ipv4Addr],
        ) -> anyhow::Result<Self> {
            validate_adapter_name(adapter_name).map_err(anyhow::Error::msg)?;

            let mut guard = Self {
                adapter_name: adapter_name.to_owned(),
                installed: Vec::new(),
                cleaned: false,
            };

            let addr_str = ipv4_addr.to_string();
            let mask_str = prefix_to_ipv4_mask(ipv4_prefix).to_string();

            run_checked(
                "netsh",
                &[
                    "interface",
                    "ip",
                    "set",
                    "address",
                    &format!("name={adapter_name}"),
                    "source=static",
                    &format!("addr={addr_str}"),
                    &format!("mask={mask_str}"),
                ],
            )?;

            let _ = Command::new("netsh")
                .args([
                    "interface",
                    "ipv4",
                    "set",
                    "subinterface",
                    adapter_name,
                    &format!("mtu={mtu}"),
                    "store=active",
                ])
                .status();

            let _ = Command::new("netsh")
                .args([
                    "interface",
                    "ipv4",
                    "set",
                    "interface",
                    adapter_name,
                    "metric=1",
                    "forwarding=enabled",
                    "store=active",
                ])
                .status();

            if let Some(dns) = dns_server {
                run_checked(
                    "netsh",
                    &[
                        "interface",
                        "ip",
                        "set",
                        "dns",
                        &format!("name={adapter_name}"),
                        "source=static",
                        &format!("addr={dns}"),
                        "register=none",
                        "validate=no",
                    ],
                )?;
            }

            if !auto_route {
                return Ok(guard);
            }

            // Discover physical default gateway BEFORE adding split default routes.
            let phys = discover_physical_gateway()?;
            info!(
                gateway = %phys.gateway,
                if_index = phys.if_index,
                bypass_servers = bypass_ips.len(),
                "Discovered physical default gateway for anti-loop bypass routes"
            );

            // 1. Pin /32 bypass routes for every configured proxy server IP.
            for &ip in bypass_ips {
                if let Err(err) = guard.add_bypass(ip.to_string(), "255.255.255.255", &phys) {
                    guard.cleanup();
                    return Err(err);
                }
            }

            // 2. Pin RFC1918 LAN subnets to physical gateway so local network stays reachable.
            for (net, mask) in [
                ("10.0.0.0", "255.0.0.0"),
                ("172.16.0.0", "255.240.0.0"),
                ("192.168.0.0", "255.255.0.0"),
            ] {
                if let Err(err) = guard.add_bypass(net.to_owned(), mask, &phys) {
                    warn!(subnet = net, error = %err, "LAN bypass route add skipped");
                }
            }

            // 3. Install split default routes (0.0.0.0/1 + 128.0.0.0/1) onto Wintun.
            for cidr in ["0.0.0.0/1", "128.0.0.0/1"] {
                if let Err(err) = guard.add_tun_route(cidr, &addr_str) {
                    guard.cleanup();
                    return Err(err);
                }
            }

            flush_dns_resolver_cache();
            info!(
                adapter = %adapter_name,
                tun_ip = %ipv4_addr,
                dns = ?dns_server,
                routes = guard.installed.len(),
                "Installed Windows Wintun system routes"
            );
            Ok(guard)
        }

        fn add_bypass(
            &mut self,
            dest: String,
            mask: &str,
            phys: &PhysicalGateway,
        ) -> anyhow::Result<()> {
            let gw = phys.gateway.to_string();
            let if_str = phys.if_index.to_string();
            run_checked(
                "route",
                &[
                    "add", &dest, "mask", mask, &gw, "metric", "1", "if", &if_str,
                ],
            )?;
            self.installed.push(InstalledRoute::Bypass {
                dest,
                mask: mask.to_owned(),
                gateway: gw,
                if_index: phys.if_index,
            });
            Ok(())
        }

        fn add_tun_route(&mut self, cidr: &str, nexthop: &str) -> anyhow::Result<()> {
            run_checked(
                "netsh",
                &[
                    "interface",
                    "ipv4",
                    "add",
                    "route",
                    cidr,
                    &self.adapter_name,
                    nexthop,
                    "metric=1",
                    "store=active",
                ],
            )?;
            self.installed.push(InstalledRoute::NetshTun {
                cidr: cidr.to_owned(),
                adapter: self.adapter_name.clone(),
                nexthop: nexthop.to_owned(),
            });
            Ok(())
        }

        /// Remove all installed routes in reverse order. Idempotent.
        pub fn cleanup(&mut self) {
            if self.cleaned {
                return;
            }
            self.cleaned = true;
            if !self.installed.is_empty() {
                info!(
                    adapter = %self.adapter_name,
                    count = self.installed.len(),
                    "Restoring Windows routing table"
                );
            }
            for route in self.installed.iter().rev() {
                route.remove();
            }
            self.installed.clear();
            flush_dns_resolver_cache();
        }
    }

    impl Drop for RouteGuard {
        fn drop(&mut self) {
            self.cleanup();
        }
    }

    fn run_checked(program: &str, args: &[&str]) -> anyhow::Result<()> {
        let output = Command::new(program).args(args).output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            anyhow::bail!(
                "command `{program} {}` failed (exit {:?}): {} {}",
                args.join(" "),
                output.status.code(),
                stdout.trim(),
                stderr.trim()
            );
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod platform {
    use std::net::Ipv4Addr;

    pub struct RouteGuard;

    impl RouteGuard {
        #[allow(clippy::too_many_arguments)]
        pub fn apply(
            _adapter_name: &str,
            _ipv4_addr: Ipv4Addr,
            _ipv4_prefix: u8,
            _mtu: u16,
            _dns_server: Option<Ipv4Addr>,
            _auto_route: bool,
            _bypass_ips: &[Ipv4Addr],
        ) -> anyhow::Result<Self> {
            Ok(Self)
        }

        pub fn cleanup(&mut self) {}
    }
}

#[allow(unused_imports)]
pub use platform::RouteGuard;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_adapter_names() {
        assert!(validate_adapter_name("honk").is_ok());
        assert!(validate_adapter_name("honk_tun-01").is_ok());
        assert!(validate_adapter_name("Honk TUN").is_ok());
        assert!(validate_adapter_name("").is_err());
        assert!(validate_adapter_name("honk;whoami").is_err());
        assert!(validate_adapter_name("honk&calc").is_err());
    }

    #[test]
    fn converts_prefix_to_mask() {
        assert_eq!(prefix_to_ipv4_mask(24), Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(prefix_to_ipv4_mask(32), Ipv4Addr::new(255, 255, 255, 255));
        assert_eq!(prefix_to_ipv4_mask(0), Ipv4Addr::new(0, 0, 0, 0));
    }
}
