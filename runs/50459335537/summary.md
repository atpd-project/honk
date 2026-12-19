# honk vs sing-box vs concord Benchmark Comparison

- **honk-core binary**: `28.39 MiB` | **sing-box binary**: `87.36 MiB` (`sing-box version testing-ebpf-feea104`) | **concord binary**: `36.00 MiB` (`main-0b9ec3d`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns
- **Upstream Mode**: `dual-end (honk↔honk vs sing-box↔sing-box; snell_v6→honk)`

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | TCP CPU% | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | UDP CPU% | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 105.7 | 47.87 | 47.93 | 126.365 | 0.1 | 182850.3 / 2.96 | 30027.5 | 56854.7 / 0.821 | 0.2 | 91345.2 (0.835) | 37.51 |
| `singbox_ebpf_socket_assign_direct` | 135.9 | 65.39 | 116.21 | 65.944 | 82.3 | 121890.3 / 2.86 | 8197.7 | 71073.5 / 0.975 | 146.1 | 37203.5 (1.066) | 104.12 |
| `singbox_tun_go_direct` | 173.2 | 62.7 | 89.13 | 64.394 | 84.3 | 112823.1 / 3.05 | 6452.5 | 69336.6 / 1.182 | 48.8 | 36063.7 (0.799) | 89.13 |
| `concord_tproxy_direct` | 23.1 | 17.82 | 27.85 | 63.043 | 77.8 | 121542.3 / 2.5 | 11606.6 | 56509.3 / 0.898 | 51.2 | 70994.6 (0.596) | 19.95 |
| `concord_tun_system_direct` | 23.7 | 19.04 | 48.16 | 53.715 | 157.9 | 122394.5 / 3.49 | 20431.2 | 56331.0 / 0.872 | 56.9 | 67486.2 (0.698) | 25.08 |
| `honk_vless_tls` | 84.5 | 45.02 | 49.64 | 29.375 | 138.9 | 87002.4 / 3.37 | - | - | - | - | - |
| `singbox_ebpf_vless_tls` | 146.8 | 66.05 | 106.69 | 17.951 | 124.0 | 77614.4 / 4.09 | - | - | - | - | - |
| `singbox_tun_go_vless_tls` | 135.5 | 63.46 | 106.56 | 17.108 | 123.8 | 73870.1 / 4.24 | - | - | - | - | - |
| `concord_tproxy_vless_tls` | 23.5 | 20.97 | 26.9 | 17.906 | 179.5 | 86197.9 / 3.22 | - | - | - | - | - |
| `concord_tun_system_vless_tls` | 24.9 | 22.32 | 60.29 | 13.033 | 194.7 | 79521.8 / 3.31 | - | - | - | - | - |
| `honk_vless_vision` | 100.6 | 51.76 | 54.07 | 23.744 | 151.6 | 81739.2 / 3.38 | - | - | - | - | - |
| `singbox_ebpf_vless_vision` | 148.6 | 66.19 | 111.83 | 17.2 | 134.9 | 76085.0 / 4.09 | - | - | - | - | - |
| `singbox_tun_go_vless_vision` | 123.8 | 62.21 | 98.51 | 16.125 | 137.3 | 72469.8 / 4.19 | - | - | - | - | - |
| `concord_tproxy_vless_vision` | 23.7 | 20.93 | 26.82 | 17.35 | 179.7 | 83859.6 / 3.27 | - | - | - | - | - |
| `concord_tun_system_vless_vision` | 25.1 | 22.38 | 60.2 | 13.213 | 194.2 | 77820.3 / 3.37 | - | - | - | - | - |
| `honk_ss_aead` | 85.2 | 48.12 | 48.53 | 28.555 | 137.0 | 81415.8 / 3.36 | - | - | - | - | - |
| `singbox_ebpf_ss_aead` | 150.2 | 66.61 | 88.83 | 16.752 | 123.5 | 77119.7 / 3.87 | - | - | - | - | - |
| `singbox_tun_go_ss_aead` | 121.2 | 61.82 | 80.08 | 16.631 | 120.9 | 73273.8 / 4.11 | - | - | - | - | - |
| `concord_tproxy_ss_aead` | 23.4 | 19.11 | 22.21 | 26.404 | 149.0 | 82825.1 / 3.39 | - | - | - | - | - |
| `concord_tun_system_ss_aead` | 23.5 | 20.78 | 58.37 | 17.535 | 183.3 | 78103.2 / 3.35 | - | - | - | - | - |
| `honk_ss_2022` | 102.6 | 41.64 | 42.78 | 28.83 | 135.5 | 82737.3 / 3.33 | - | - | - | - | - |
| `singbox_ebpf_ss_2022` | 136.4 | 65.43 | 89.75 | 19.342 | 124.9 | 77785.5 / 3.84 | - | - | - | - | - |
| `singbox_tun_go_ss_2022` | 132.4 | 62.41 | 79.5 | 19.645 | 126.5 | 73615.2 / 4.13 | - | - | - | - | - |
| `concord_tproxy_ss_2022` | 23.3 | 19.36 | 23.99 | 31.684 | 139.1 | 84676.5 / 3.39 | - | - | - | - | - |
| `concord_tun_system_ss_2022` | 23.1 | 20.66 | 58.34 | 18.182 | 183.9 | 78087.4 / 3.33 | - | - | - | - | - |
| `honk_snell_v6` | 102.6 | 46.32 | 53.3 | 21.807 | 148.9 | 63562.3 / 4.19 | - | - | - | - | - |
| `singbox_ebpf_snell_v6` | 147.6 | 66.49 | 87.4 | 15.333 | 178.5 | 58367.7 / 5.33 | - | - | - | - | - |
| `singbox_tun_go_snell_v6` | 147.5 | 62.64 | 77.42 | 15.058 | 177.2 | 56723.2 / 5.48 | - | - | - | - | - |
| `concord_tproxy_snell_v6` | 23.2 | 19.12 | 24.0 | 21.084 | 155.3 | 60548.3 / 4.55 | - | - | - | - | - |
| `concord_tun_system_snell_v6` | 23.8 | 20.57 | 57.99 | 14.382 | 182.1 | 56661.6 / 4.89 | - | - | - | - | - |
| `honk_hy2` | 85.2 | 44.36 | 63.59 | 6.345 | 118.4 | 76753.4 / 3.27 | - | - | - | - | - |
| `singbox_ebpf_hy2` | 136.7 | 68.21 | 111.81 | 3.594 | 128.1 | 67976.3 / 3.83 | - | - | - | - | - |
| `singbox_tun_go_hy2` | 124.4 | 65.14 | 102.66 | 3.5 | 128.4 | 65749.9 / 3.94 | - | - | - | - | - |
| `concord_tproxy_hy2` | 25.5 | 22.17 | 39.04 | 3.464 | 119.1 | 75018.4 / 3.25 | - | - | - | - | - |
| `concord_tun_system_hy2` | 25.8 | 22.83 | 73.75 | 3.195 | 128.1 | 66930.0 / 3.54 | - | - | - | - | - |

## Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go | `concord` TProxy | `concord` TUN sys |
|---|---:|---:|---:|---:|---:|
| **Direct** | 126.36G / 182.9k / 47.9M | 65.94G / 121.9k / 116.2M | 64.39G / 112.8k / 89.1M | 63.04G / 121.5k / 27.9M | 53.72G / 122.4k / 48.2M |
| **VLESS+TLS** | 29.38G / 87.0k / 49.6M | 17.95G / 77.6k / 106.7M | 17.11G / 73.9k / 106.6M | 17.91G / 86.2k / 26.9M | 13.03G / 79.5k / 60.3M |
| **VLESS+Vision** | 23.74G / 81.7k / 54.1M | 17.20G / 76.1k / 111.8M | 16.12G / 72.5k / 98.5M | 17.35G / 83.9k / 26.8M | 13.21G / 77.8k / 60.2M |
| **SS AEAD** | 28.55G / 81.4k / 48.5M | 16.75G / 77.1k / 88.8M | 16.63G / 73.3k / 80.1M | 26.40G / 82.8k / 22.2M | 17.54G / 78.1k / 58.4M |
| **SS-2022** | 28.83G / 82.7k / 42.8M | 19.34G / 77.8k / 89.8M | 19.64G / 73.6k / 79.5M | 31.68G / 84.7k / 24.0M | 18.18G / 78.1k / 58.3M |
| **Snell v6** | 21.81G / 63.6k / 53.3M | 15.33G / 58.4k / 87.4M | 15.06G / 56.7k / 77.4M | 21.08G / 60.5k / 24.0M | 14.38G / 56.7k / 58.0M |
| **Hysteria2** | 6.34G / 76.8k / 63.6M | 3.59G / 68.0k / 111.8M | 3.50G / 65.7k / 102.7M | 3.46G / 75.0k / 39.0M | 3.19G / 66.9k / 73.8M |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +91.6% (honk better) | +50.0% (honk better) | -58.8% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +96.2% (honk better) | +62.1% (honk better) | -46.2% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +63.6% (honk better) | +12.1% (honk better) | -53.5% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +71.7% (honk better) | +17.8% (honk better) | -53.4% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box eBPF) | +38.0% (honk better) | +7.4% (honk better) | -51.6% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box TUN Go stack) | +47.2% (honk better) | +12.8% (honk better) | -45.1% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +70.5% (honk better) | +5.6% (honk better) | -45.4% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +71.7% (honk better) | +11.1% (honk better) | -39.4% (honk better) |
| Shadowsocks 2022 (honk eBPF vs sing-box eBPF) | +49.1% (honk better) | +6.4% (honk better) | -52.3% (honk better) |
| Shadowsocks 2022 (honk eBPF vs sing-box TUN Go stack) | +46.8% (honk better) | +12.4% (honk better) | -46.2% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +42.2% (honk better) | +8.9% (honk better) | -39.0% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +44.8% (honk better) | +12.1% (honk better) | -31.2% (honk better) |
| Hysteria2 (honk eBPF vs sing-box eBPF) | +76.5% (honk better) | +12.9% (honk better) | -43.1% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | +81.3% (honk better) | +16.7% (honk better) | -38.1% (honk better) |
| Direct (honk eBPF vs concord TProxy) | +100.4% (honk better) | +50.4% (honk better) | +72.1% (concord better) |
| Direct (honk eBPF vs concord TUN system) | +135.3% (honk better) | +49.4% (honk better) | -0.5% (honk better) |
| VLESS+TLS (honk eBPF vs concord TProxy) | +64.1% (honk better) | +0.9% (honk better) | +84.5% (concord better) |
| VLESS+TLS (honk eBPF vs concord TUN system) | +125.4% (honk better) | +9.4% (honk better) | -17.7% (honk better) |
| VLESS+Vision (honk eBPF vs concord TProxy) | +36.9% (honk better) | -2.5% (concord better) | +101.6% (concord better) |
| VLESS+Vision (honk eBPF vs concord TUN system) | +79.7% (honk better) | +5.0% (honk better) | -10.2% (honk better) |
| Shadowsocks AEAD (honk eBPF vs concord TProxy) | +8.1% (honk better) | -1.7% (concord better) | +118.5% (concord better) |
| Shadowsocks AEAD (honk eBPF vs concord TUN system) | +62.8% (honk better) | +4.2% (honk better) | -16.9% (honk better) |
| Shadowsocks 2022 (honk eBPF vs concord TProxy) | -9.0% (concord better) | -2.3% (concord better) | +78.3% (concord better) |
| Shadowsocks 2022 (honk eBPF vs concord TUN system) | +58.6% (honk better) | +6.0% (honk better) | -26.7% (honk better) |
| Snell v6 (honk eBPF vs concord TProxy) | +3.4% (honk better) | +5.0% (honk better) | +122.1% (concord better) |
| Snell v6 (honk eBPF vs concord TUN system) | +51.6% (honk better) | +12.2% (honk better) | -8.1% (honk better) |
| Hysteria2 (honk eBPF vs concord TProxy) | +83.2% (honk better) | +2.3% (honk better) | +62.9% (concord better) |
| Hysteria2 (honk eBPF vs concord TUN system) | +98.6% (honk better) | +14.7% (honk better) | -13.8% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "concord tp direct", "concord tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "concord tp vless", "concord tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "concord tp vision", "concord tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "concord tp ss", "concord tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "concord tp ss2022", "concord tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "concord tp snell6", "concord tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "concord tp hy2", "concord tun hy2"]
  y-axis "Gbps" 0 --> 158
  bar [126.365, 65.944, 64.394, 63.043, 53.715, 29.375, 17.951, 17.108, 17.906, 13.033, 23.744, 17.2, 16.125, 17.35, 13.213, 28.555, 16.752, 16.631, 26.404, 17.535, 28.83, 19.342, 19.645, 31.684, 18.182, 21.807, 15.333, 15.058, 21.084, 14.382, 6.345, 3.594, 3.5, 3.464, 3.195]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "concord tp direct", "concord tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "concord tp vless", "concord tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "concord tp vision", "concord tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "concord tp ss", "concord tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "concord tp ss2022", "concord tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "concord tp snell6", "concord tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "concord tp hy2", "concord tun hy2"]
  y-axis "MiB" 0 --> 145
  bar [47.93, 116.21, 89.13, 27.85, 48.16, 49.64, 106.69, 106.56, 26.9, 60.29, 54.07, 111.83, 98.51, 26.82, 60.2, 48.53, 88.83, 80.08, 22.21, 58.37, 42.78, 89.75, 79.5, 23.99, 58.34, 53.3, 87.4, 77.42, 24.0, 57.99, 63.59, 111.81, 102.66, 39.04, 73.75]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "concord tp direct", "concord tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "concord tp vless", "concord tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "concord tp vision", "concord tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "concord tp ss", "concord tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "concord tp ss2022", "concord tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "concord tp snell6", "concord tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "concord tp hy2", "concord tun hy2"]
  y-axis "Req/sec" 0 --> 219420
  bar [182850.3, 121890.3, 112823.1, 121542.3, 122394.5, 87002.4, 77614.4, 73870.1, 86197.9, 79521.8, 81739.2, 76085.0, 72469.8, 83859.6, 77820.3, 81415.8, 77119.7, 73273.8, 82825.1, 78103.2, 82737.3, 77785.5, 73615.2, 84676.5, 78087.4, 63562.3, 58367.7, 56723.2, 60548.3, 56661.6, 76753.4, 67976.3, 65749.9, 75018.4, 66930.0]
```

## Kernel Drop Counters (delta per iperf run)

| Scenario | Test | Non-zero counters |
|---|---|---|
| `honk_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 10198 |
| `singbox_ebpf_socket_assign_direct` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 1831 |
| `singbox_ebpf_socket_assign_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 29949, `ns_proxy.Tcp.RetransSegs` 4846 |
| `singbox_tun_go_direct` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 1, `ns_upstream.TcpExt.PruneCalled` 2 |
| `singbox_tun_go_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 1405, `ns_proxy.Tcp.RetransSegs` 22800, `ns_upstream.TcpExt.PruneCalled` 1 |
| `concord_tproxy_direct` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 93 |
| `concord_tproxy_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 1026, `ns_proxy.Tcp.RetransSegs` 30205 |
| `concord_tun_system_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 1222, `ns_proxy.Tcp.RetransSegs` 1214 |
| `honk_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6018, `ns_proxy.Tcp.RetransSegs` 1269, `ns_upstream.Tcp.RetransSegs` 27 |
| `singbox_ebpf_vless_tls` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 438 |
| `singbox_ebpf_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6228, `ns_proxy.Tcp.RetransSegs` 1168, `ns_upstream.Tcp.RetransSegs` 6727 |
| `singbox_tun_go_vless_tls` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 497 |
| `singbox_tun_go_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2574, `ns_proxy.Tcp.RetransSegs` 1480, `ns_upstream.Tcp.RetransSegs` 4732 |
| `concord_tproxy_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4533, `ns_proxy.Tcp.RetransSegs` 154, `ns_upstream.Tcp.RetransSegs` 47 |
| `concord_tun_system_vless_tls` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 3 |
| `concord_tun_system_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3378, `ns_proxy.Tcp.RetransSegs` 71, `ns_upstream.Tcp.RetransSegs` 27 |
| `honk_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 19 |
| `honk_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6870, `ns_proxy.Tcp.RetransSegs` 659, `ns_upstream.Tcp.RetransSegs` 66, `ns_upstream.TcpExt.PruneCalled` 1 |
| `singbox_ebpf_vless_vision` | `tcp_1stream` | `ns_proxy.Tcp.RetransSegs` 19, `ns_upstream.Tcp.RetransSegs` 395 |
| `singbox_ebpf_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7617, `ns_proxy.Tcp.RetransSegs` 1149, `ns_upstream.Tcp.RetransSegs` 5101 |
| `singbox_tun_go_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 269 |
| `singbox_tun_go_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2544, `ns_proxy.Tcp.RetransSegs` 1520, `ns_upstream.Tcp.RetransSegs` 4149 |
| `concord_tproxy_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3105, `ns_proxy.Tcp.RetransSegs` 166, `ns_upstream.Tcp.RetransSegs` 19 |
| `concord_tun_system_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 1880, `ns_proxy.Tcp.RetransSegs` 53, `ns_upstream.Tcp.RetransSegs` 33 |
| `honk_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6897, `ns_proxy.Tcp.RetransSegs` 1028, `ns_upstream.Tcp.RetransSegs` 27 |
| `singbox_ebpf_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 279 |
| `singbox_ebpf_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3268, `ns_proxy.Tcp.RetransSegs` 1200, `ns_upstream.Tcp.RetransSegs` 4491, `ns_upstream.TcpExt.PruneCalled` 1 |
| `singbox_tun_go_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 294 |
| `singbox_tun_go_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 1939, `ns_proxy.Tcp.RetransSegs` 944, `ns_upstream.Tcp.RetransSegs` 5851, `ns_upstream.TcpExt.PruneCalled` 4 |
| `concord_tproxy_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 47 |
| `concord_tproxy_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4379, `ns_proxy.Tcp.RetransSegs` 879, `ns_upstream.Tcp.RetransSegs` 14 |
| `concord_tun_system_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 3 |
| `concord_tun_system_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 8085, `ns_proxy.Tcp.RetransSegs` 66, `ns_upstream.Tcp.RetransSegs` 32 |
| `honk_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6407, `ns_proxy.Tcp.RetransSegs` 763, `ns_upstream.Tcp.RetransSegs` 18 |
| `singbox_ebpf_ss_2022` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 154 |
| `singbox_ebpf_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6253, `ns_proxy.Tcp.RetransSegs` 1434, `ns_upstream.Tcp.RetransSegs` 3510 |
| `singbox_tun_go_ss_2022` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 211 |
| `singbox_tun_go_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3384, `ns_proxy.Tcp.RetransSegs` 1879, `ns_upstream.Tcp.RetransSegs` 4417 |
| `concord_tproxy_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6435, `ns_proxy.Tcp.RetransSegs` 2538, `ns_upstream.Tcp.RetransSegs` 35 |
| `concord_tun_system_ss_2022` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 8 |
| `concord_tun_system_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5432, `ns_proxy.Tcp.RetransSegs` 86, `ns_upstream.Tcp.RetransSegs` 86 |
| `honk_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5877, `ns_proxy.Tcp.RetransSegs` 919, `ns_upstream.Tcp.RetransSegs` 9 |
| `singbox_ebpf_snell_v6` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 1 |
| `singbox_ebpf_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6295, `ns_proxy.Tcp.RetransSegs` 322, `ns_upstream.Tcp.RetransSegs` 32 |
| `singbox_tun_go_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3378, `ns_proxy.Tcp.RetransSegs` 317, `ns_upstream.Tcp.RetransSegs` 50 |
| `concord_tproxy_snell_v6` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 8 |
| `concord_tproxy_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4519, `ns_proxy.Tcp.RetransSegs` 880, `ns_upstream.Tcp.RetransSegs` 16 |
| `concord_tun_system_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3580, `ns_proxy.Tcp.RetransSegs` 149, `ns_upstream.Tcp.RetransSegs` 27 |
| `honk_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 327, `ns_upstream.Tcp.RetransSegs` 1 |
| `honk_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5939 |
| `singbox_ebpf_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 12 |
| `singbox_tun_go_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 14 |
| `concord_tproxy_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 400, `ns_upstream.Tcp.RetransSegs` 17 |
| `concord_tproxy_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2117 |
| `concord_tun_system_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 1436, `ns_upstream.Tcp.RetransSegs` 13 |
| `concord_tun_system_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 22 |
