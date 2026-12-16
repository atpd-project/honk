//! Cross-platform default WAN interface detection and change monitor.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;

/// Summary of the host's currently active default egress network interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultInterface {
    pub name: String,
    pub index: u32,
}

/// Parse Linux `/proc/net/route` content and pick the lowest-metric `RTF_UP | RTF_GATEWAY`
/// default route (`Destination == 00000000` and `Mask == 00000000`), skipping excluded names.
pub fn parse_proc_net_route(content: &str, excluded: &[String]) -> Option<String> {
    const RTF_UP: u32 = 0x1;
    const RTF_GATEWAY: u32 = 0x2;

    let mut best: Option<(u32, String)> = None;
    for line in content.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let Some(iface) = fields.next() else {
            continue;
        };
        let Some(dest) = fields.next() else {
            continue;
        };
        let _gateway = fields.next()?;
        let Some(flags_hex) = fields.next() else {
            continue;
        };
        let _refcnt = fields.next()?;
        let _use = fields.next()?;
        let Some(metric_str) = fields.next() else {
            continue;
        };
        let Some(mask) = fields.next() else {
            continue;
        };
        if dest != "00000000" || mask != "00000000" {
            continue;
        }
        let Ok(flags) = u32::from_str_radix(flags_hex, 16) else {
            continue;
        };
        if (flags & (RTF_UP | RTF_GATEWAY)) != (RTF_UP | RTF_GATEWAY) {
            continue;
        }
        if excluded.iter().any(|ex| ex.eq_ignore_ascii_case(iface)) {
            continue;
        }
        let metric = metric_str.parse::<u32>().unwrap_or(u32::MAX);
        match &best {
            Some((best_metric, _)) if metric >= *best_metric => {}
            _ => best = Some((metric, iface.to_owned())),
        }
    }
    best.map(|(_, iface)| iface)
}

/// Detect the host's current default egress interface, skipping any names in `excluded`.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn detect_default_interface(excluded: &[String]) -> Option<DefaultInterface> {
    let content = std::fs::read_to_string("/proc/net/route").ok()?;
    let name = parse_proc_net_route(&content, excluded)?;
    let c_name = std::ffi::CString::new(name.as_str()).ok()?;
    // SAFETY: `c_name` is a valid NUL-terminated string.
    let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    Some(DefaultInterface { name, index })
}

/// Detect the host's current default egress interface on Windows via `GetBestInterface`.
#[cfg(windows)]
pub fn detect_default_interface(excluded: &[String]) -> Option<DefaultInterface> {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToAlias, GetBestInterface,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::{IF_MAX_STRING_SIZE, NET_LUID_LH};

    let mut index: u32 = 0;
    let dest = u32::from_ne_bytes([1, 1, 1, 1]);
    // SAFETY: `index` is a valid out pointer.
    if unsafe { GetBestInterface(dest, &mut index) } != NO_ERROR || index == 0 {
        return None;
    }
    let mut name = format!("if{index}");
    let mut luid = NET_LUID_LH { Value: 0 };
    // SAFETY: `luid` is a valid out pointer.
    if unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) } == NO_ERROR {
        let mut alias = [0u16; IF_MAX_STRING_SIZE as usize + 1];
        // SAFETY: `alias` is a valid writable buffer with exact length.
        if unsafe { ConvertInterfaceLuidToAlias(&luid, alias.as_mut_ptr(), alias.len()) }
            == NO_ERROR
        {
            name =
                String::from_utf16_lossy(alias.split(|&unit| unit == 0).next().unwrap_or_default());
        }
    }
    if excluded.iter().any(|ex| ex.eq_ignore_ascii_case(&name)) {
        return None;
    }
    Some(DefaultInterface { name, index })
}

/// Fallback default egress interface probe for BSD/macOS targets.
#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
pub fn detect_default_interface(excluded: &[String]) -> Option<DefaultInterface> {
    let output = std::process::Command::new("route")
        .args(["-n", "get", "default"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let name = stdout.lines().find_map(|line| {
        let trimmed = line.trim();
        trimmed
            .strip_prefix("interface:")
            .map(|rest| rest.trim().to_owned())
    })?;
    if excluded.iter().any(|ex| ex.eq_ignore_ascii_case(&name)) {
        return None;
    }
    let c_name = std::ffi::CString::new(name.as_str()).ok()?;
    // SAFETY: `c_name` is a valid NUL-terminated string.
    let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    Some(DefaultInterface { name, index })
}

/// Background monitor that watches for default WAN interface changes and publishes
/// updates over a [`tokio::sync::watch`] channel. Stops automatically on [`Drop`].
pub struct DefaultInterfaceMonitor {
    rx: watch::Receiver<Option<DefaultInterface>>,
    task: tokio::task::JoinHandle<()>,
}

impl DefaultInterfaceMonitor {
    /// Start monitoring the host's default interface every `interval`, ignoring `excluded`
    /// interface names (for example the local TUN adapter name).
    pub fn start(excluded: Vec<String>, interval: Duration) -> Self {
        let excluded = Arc::new(excluded);
        Self::start_with_probe(interval, move || detect_default_interface(&excluded))
    }

    /// Start a monitor driven by a custom probe closure (useful for testing).
    pub fn start_with_probe<F>(interval: Duration, probe: F) -> Self
    where
        F: Fn() -> Option<DefaultInterface> + Send + Sync + 'static,
    {
        let initial = probe();
        let (tx, rx) = watch::channel(initial);
        let period = interval.max(Duration::from_millis(50));
        let task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(period);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // First tick fires immediately; we already ran the initial probe synchronously.
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let next = probe();
                if *tx.borrow() != next {
                    let _ = tx.send(next);
                }
            }
        });
        Self { rx, task }
    }

    /// Return the most recently observed default interface.
    pub fn current(&self) -> Option<DefaultInterface> {
        self.rx.borrow().clone()
    }

    /// Subscribe to future default-interface change notifications.
    pub fn subscribe(&self) -> watch::Receiver<Option<DefaultInterface>> {
        self.rx.clone()
    }
}

impl Drop for DefaultInterfaceMonitor {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn parse_proc_net_route_picks_lowest_metric_and_skips_excluded() {
        let sample = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
tun0\t00000000\t0100000A\t0003\t0\t0\t10\t00000000\t0\t0\t0
wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
eth0\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth1\t00000000\t0100A8C0\t0001\t0\t0\t5\t00000000\t0\t0\t0
";
        let excluded = vec!["tun0".to_owned()];
        assert_eq!(
            parse_proc_net_route(sample, &excluded).as_deref(),
            Some("eth0")
        );
        let excluded_both = vec!["tun0".to_owned(), "eth0".to_owned()];
        assert_eq!(
            parse_proc_net_route(sample, &excluded_both).as_deref(),
            Some("wlan0")
        );
    }

    #[tokio::test]
    async fn monitor_publishes_changes_and_stops_on_drop() {
        let step = Arc::new(AtomicUsize::new(0));
        let step_probe = Arc::clone(&step);
        let monitor =
            DefaultInterfaceMonitor::start_with_probe(Duration::from_millis(50), move || {
                let n = step_probe.fetch_add(1, Ordering::Relaxed);
                if n == 0 {
                    Some(DefaultInterface {
                        name: "eth0".to_owned(),
                        index: 2,
                    })
                } else {
                    Some(DefaultInterface {
                        name: "wlan0".to_owned(),
                        index: 3,
                    })
                }
            });
        assert_eq!(
            monitor.current().as_ref().map(|i| i.name.as_str()),
            Some("eth0")
        );
        let mut rx = monitor.subscribe();
        tokio::time::timeout(Duration::from_secs(1), rx.changed())
            .await
            .expect("interface change should fire")
            .expect("channel should stay open");
        assert_eq!(rx.borrow().as_ref().map(|i| i.name.as_str()), Some("wlan0"));
        drop(monitor);
    }
}
