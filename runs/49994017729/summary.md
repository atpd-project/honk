# honk vs sing-box vs concord Benchmark Comparison

- **honk-core binary**: `27.41 MiB` | **sing-box binary**: `87.36 MiB` (`sing-box version testing-ebpf-feea104`) | **concord binary**: `36.00 MiB` (`main-0b9ec3d`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns
- **Upstream Mode**: `dual-end (honk↔honk vs sing-box↔sing-box; snell_v6→honk)`

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | TCP CPU% | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | UDP CPU% | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 87.5 | 47.17 | 47.37 | 132.212 | 0.2 | 192081.5 / 2.8 | 28195.8 | 58451.6 / 0.799 | 0.2 | 90806.8 (0.862) | 37.81 |
| `singbox_ebpf_socket_assign_direct` | 148.3 | 64.81 | 114.69 | 64.051 | 81.2 | 124136.7 / 2.82 | 7724.1 | 72433.2 / 0.965 | 147.5 | 37865.0 (1.071) | 107.0 |
| `singbox_tun_go_direct` | 203.6 | 62.16 | 87.14 | 64.496 | 84.1 | 115586.1 / 2.95 | 6866.0 | 71202.5 / 1.176 | 49.2 | 36315.8 (0.781) | 87.14 |
| `concord_tproxy_direct` | 24.1 | 17.61 | 27.45 | 60.492 | 73.1 | 124989.8 / 2.46 | 11281.7 | 58434.8 / 0.881 | 53.1 | 70301.8 (0.591) | 19.55 |
| `concord_tun_system_direct` | 23.8 | 18.67 | 47.73 | 51.423 | 158.4 | 121334.9 / 3.47 | 20342.4 | 60395.6 / 0.854 | 57.5 | 69720.0 (0.651) | 24.89 |
| `honk_vless_tls` | 86.0 | 44.45 | 54.04 | 27.587 | 137.4 | 87466.9 / 3.31 | - | - | - | - | - |
| `singbox_ebpf_vless_tls` | 149.2 | 67.1 | 108.04 | 17.666 | 123.0 | 78144.2 / 4.03 | - | - | - | - | - |
| `singbox_tun_go_vless_tls` | 124.5 | 62.34 | 99.9 | 16.8 | 124.0 | 74295.5 / 4.13 | - | - | - | - | - |
| `concord_tproxy_vless_tls` | 25.7 | 20.82 | 26.45 | 16.434 | 178.3 | 85899.2 / 3.26 | - | - | - | - | - |
| `concord_tun_system_vless_tls` | 24.8 | 22.55 | 59.75 | 12.372 | 194.9 | 77690.7 / 3.41 | - | - | - | - | - |
| `honk_vless_vision` | 93.0 | 57.65 | 62.5 | 23.002 | 151.7 | 81884.1 / 3.45 | - | - | - | - | - |
| `singbox_ebpf_vless_vision` | 149.6 | 66.59 | 113.71 | 16.834 | 135.8 | 77178.8 / 4.05 | - | - | - | - | - |
| `singbox_tun_go_vless_vision` | 120.4 | 62.97 | 98.86 | 15.813 | 137.8 | 71984.0 / 4.29 | - | - | - | - | - |
| `concord_tproxy_vless_vision` | 24.8 | 20.68 | 26.61 | 16.456 | 178.5 | 84026.8 / 3.28 | - | - | - | - | - |
| `concord_tun_system_vless_vision` | 25.0 | 22.18 | 59.78 | 12.144 | 193.3 | 78075.7 / 3.36 | - | - | - | - | - |
| `honk_ss_aead` | 92.2 | 48.52 | 48.83 | 26.208 | 137.9 | 82322.8 / 3.27 | - | - | - | - | - |
| `singbox_ebpf_ss_aead` | 152.2 | 65.96 | 88.02 | 16.827 | 123.9 | 77429.2 / 3.88 | - | - | - | - | - |
| `singbox_tun_go_ss_aead` | 134.8 | 62.05 | 81.4 | 16.348 | 121.0 | 74244.6 / 4.05 | - | - | - | - | - |
| `concord_tproxy_ss_aead` | 23.6 | 19.25 | 22.56 | 25.598 | 148.8 | 84623.4 / 3.27 | - | - | - | - | - |
| `concord_tun_system_ss_aead` | 24.3 | 20.59 | 58.08 | 17.096 | 180.8 | 78871.9 / 3.31 | - | - | - | - | - |
| `honk_ss_2022` | 100.7 | 55.36 | 57.45 | 27.835 | 137.4 | 83983.1 / 3.3 | - | - | - | - | - |
| `singbox_ebpf_ss_2022` | 136.8 | 65.73 | 90.27 | 18.477 | 124.4 | 77484.6 / 3.89 | - | - | - | - | - |
| `singbox_tun_go_ss_2022` | 134.1 | 62.82 | 80.98 | 17.987 | 125.5 | 73642.6 / 4.1 | - | - | - | - | - |
| `concord_tproxy_ss_2022` | 23.7 | 19.26 | 23.19 | 26.871 | 138.1 | 84503.9 / 3.26 | - | - | - | - | - |
| `concord_tun_system_ss_2022` | 24.9 | 20.63 | 61.68 | 17.101 | 183.8 | 79412.2 / 3.29 | - | - | - | - | - |
| `honk_snell_v6` | 100.1 | 55.75 | 61.75 | 21.387 | 149.4 | 63843.9 / 4.14 | - | - | - | - | - |
| `singbox_ebpf_snell_v6` | 150.5 | 66.28 | 87.4 | 15.282 | 177.0 | 59759.8 / 5.19 | - | - | - | - | - |
| `singbox_tun_go_snell_v6` | 131.8 | 62.59 | 77.25 | 14.85 | 176.5 | 56493.9 / 5.5 | - | - | - | - | - |
| `concord_tproxy_snell_v6` | 23.7 | 19.33 | 23.8 | 20.033 | 154.7 | 60192.4 / 4.52 | - | - | - | - | - |
| `concord_tun_system_snell_v6` | 23.6 | 20.77 | 58.13 | 13.54 | 181.7 | 57237.1 / 4.82 | - | - | - | - | - |
| `honk_hy2` | 87.0 | 57.8 | 65.27 | 6.253 | 118.7 | 77902.4 / 3.2 | - | - | - | - | - |
| `singbox_ebpf_hy2` | 152.8 | 69.02 | 113.74 | 3.55 | 127.4 | 67588.4 / 3.86 | - | - | - | - | - |
| `singbox_tun_go_hy2` | 123.6 | 66.26 | 101.84 | 3.522 | 127.0 | 65687.4 / 3.96 | - | - | - | - | - |
| `concord_tproxy_hy2` | 25.6 | 22.13 | 38.89 | 3.42 | 119.5 | 75702.0 / 3.24 | - | - | - | - | - |
| `concord_tun_system_hy2` | 27.5 | 23.34 | 74.13 | 3.231 | 128.5 | 68206.6 / 3.47 | - | - | - | - | - |

## Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go | `concord` TProxy | `concord` TUN sys |
|---|---:|---:|---:|---:|---:|
| **Direct** | 132.21G / 192.1k / 47.4M | 64.05G / 124.1k / 114.7M | 64.50G / 115.6k / 87.1M | 60.49G / 125.0k / 27.4M | 51.42G / 121.3k / 47.7M |
| **VLESS+TLS** | 27.59G / 87.5k / 54.0M | 17.67G / 78.1k / 108.0M | 16.80G / 74.3k / 99.9M | 16.43G / 85.9k / 26.4M | 12.37G / 77.7k / 59.8M |
| **VLESS+Vision** | 23.00G / 81.9k / 62.5M | 16.83G / 77.2k / 113.7M | 15.81G / 72.0k / 98.9M | 16.46G / 84.0k / 26.6M | 12.14G / 78.1k / 59.8M |
| **SS AEAD** | 26.21G / 82.3k / 48.8M | 16.83G / 77.4k / 88.0M | 16.35G / 74.2k / 81.4M | 25.60G / 84.6k / 22.6M | 17.10G / 78.9k / 58.1M |
| **SS-2022** | 27.84G / 84.0k / 57.5M | 18.48G / 77.5k / 90.3M | 17.99G / 73.6k / 81.0M | 26.87G / 84.5k / 23.2M | 17.10G / 79.4k / 61.7M |
| **Snell v6** | 21.39G / 63.8k / 61.8M | 15.28G / 59.8k / 87.4M | 14.85G / 56.5k / 77.2M | 20.03G / 60.2k / 23.8M | 13.54G / 57.2k / 58.1M |
| **Hysteria2** | 6.25G / 77.9k / 65.3M | 3.55G / 67.6k / 113.7M | 3.52G / 65.7k / 101.8M | 3.42G / 75.7k / 38.9M | 3.23G / 68.2k / 74.1M |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +106.4% (honk better) | +54.7% (honk better) | -58.7% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +105.0% (honk better) | +66.2% (honk better) | -45.6% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +56.2% (honk better) | +11.9% (honk better) | -50.0% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +64.2% (honk better) | +17.7% (honk better) | -45.9% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box eBPF) | +36.6% (honk better) | +6.1% (honk better) | -45.0% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box TUN Go stack) | +45.5% (honk better) | +13.8% (honk better) | -36.8% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +55.7% (honk better) | +6.3% (honk better) | -44.5% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +60.3% (honk better) | +10.9% (honk better) | -40.0% (honk better) |
| Shadowsocks 2022 (honk eBPF vs sing-box eBPF) | +50.6% (honk better) | +8.4% (honk better) | -36.4% (honk better) |
| Shadowsocks 2022 (honk eBPF vs sing-box TUN Go stack) | +54.8% (honk better) | +14.0% (honk better) | -29.1% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +39.9% (honk better) | +6.8% (honk better) | -29.3% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +44.0% (honk better) | +13.0% (honk better) | -20.1% (honk better) |
| Hysteria2 (honk eBPF vs sing-box eBPF) | +76.1% (honk better) | +15.3% (honk better) | -42.6% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | +77.5% (honk better) | +18.6% (honk better) | -35.9% (honk better) |
| Direct (honk eBPF vs concord TProxy) | +118.6% (honk better) | +53.7% (honk better) | +72.6% (concord better) |
| Direct (honk eBPF vs concord TUN system) | +157.1% (honk better) | +58.3% (honk better) | -0.8% (honk better) |
| VLESS+TLS (honk eBPF vs concord TProxy) | +67.9% (honk better) | +1.8% (honk better) | +104.3% (concord better) |
| VLESS+TLS (honk eBPF vs concord TUN system) | +123.0% (honk better) | +12.6% (honk better) | -9.6% (honk better) |
| VLESS+Vision (honk eBPF vs concord TProxy) | +39.8% (honk better) | -2.6% (concord better) | +134.9% (concord better) |
| VLESS+Vision (honk eBPF vs concord TUN system) | +89.4% (honk better) | +4.9% (honk better) | +4.6% (concord better) |
| Shadowsocks AEAD (honk eBPF vs concord TProxy) | +2.4% (honk better) | -2.7% (concord better) | +116.4% (concord better) |
| Shadowsocks AEAD (honk eBPF vs concord TUN system) | +53.3% (honk better) | +4.4% (honk better) | -15.9% (honk better) |
| Shadowsocks 2022 (honk eBPF vs concord TProxy) | +3.6% (honk better) | -0.6% (concord better) | +147.7% (concord better) |
| Shadowsocks 2022 (honk eBPF vs concord TUN system) | +62.8% (honk better) | +5.8% (honk better) | -6.9% (honk better) |
| Snell v6 (honk eBPF vs concord TProxy) | +6.8% (honk better) | +6.1% (honk better) | +159.5% (concord better) |
| Snell v6 (honk eBPF vs concord TUN system) | +58.0% (honk better) | +11.5% (honk better) | +6.2% (concord better) |
| Hysteria2 (honk eBPF vs concord TProxy) | +82.8% (honk better) | +2.9% (honk better) | +67.8% (concord better) |
| Hysteria2 (honk eBPF vs concord TUN system) | +93.5% (honk better) | +14.2% (honk better) | -12.0% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "concord tp direct", "concord tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "concord tp vless", "concord tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "concord tp vision", "concord tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "concord tp ss", "concord tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "concord tp ss2022", "concord tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "concord tp snell6", "concord tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "concord tp hy2", "concord tun hy2"]
  y-axis "Gbps" 0 --> 166
  bar [132.212, 64.051, 64.496, 60.492, 51.423, 27.587, 17.666, 16.8, 16.434, 12.372, 23.002, 16.834, 15.813, 16.456, 12.144, 26.208, 16.827, 16.348, 25.598, 17.096, 27.835, 18.477, 17.987, 26.871, 17.101, 21.387, 15.282, 14.85, 20.033, 13.54, 6.253, 3.55, 3.522, 3.42, 3.231]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "concord tp direct", "concord tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "concord tp vless", "concord tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "concord tp vision", "concord tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "concord tp ss", "concord tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "concord tp ss2022", "concord tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "concord tp snell6", "concord tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "concord tp hy2", "concord tun hy2"]
  y-axis "MiB" 0 --> 143
  bar [47.37, 114.69, 87.14, 27.45, 47.73, 54.04, 108.04, 99.9, 26.45, 59.75, 62.5, 113.71, 98.86, 26.61, 59.78, 48.83, 88.02, 81.4, 22.56, 58.08, 57.45, 90.27, 80.98, 23.19, 61.68, 61.75, 87.4, 77.25, 23.8, 58.13, 65.27, 113.74, 101.84, 38.89, 74.13]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "concord tp direct", "concord tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "concord tp vless", "concord tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "concord tp vision", "concord tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "concord tp ss", "concord tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "concord tp ss2022", "concord tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "concord tp snell6", "concord tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "concord tp hy2", "concord tun hy2"]
  y-axis "Req/sec" 0 --> 230497
  bar [192081.5, 124136.7, 115586.1, 124989.8, 121334.9, 87466.9, 78144.2, 74295.5, 85899.2, 77690.7, 81884.1, 77178.8, 71984.0, 84026.8, 78075.7, 82322.8, 77429.2, 74244.6, 84623.4, 78871.9, 83983.1, 77484.6, 73642.6, 84503.9, 79412.2, 63843.9, 59759.8, 56493.9, 60192.4, 57237.1, 77902.4, 67588.4, 65687.4, 75702.0, 68206.6]
```

## Kernel Drop Counters (delta per iperf run)

| Scenario | Test | Non-zero counters |
|---|---|---|
| `honk_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 15292 |
| `singbox_ebpf_socket_assign_direct` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 439, `ns_proxy.Tcp.RetransSegs` 489 |
| `singbox_ebpf_socket_assign_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 785, `ns_proxy.Tcp.RetransSegs` 6712 |
| `singbox_tun_go_direct` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 1483 |
| `singbox_tun_go_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 997, `ns_proxy.Tcp.RetransSegs` 17666 |
| `concord_tproxy_direct` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 370 |
| `concord_tproxy_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 1099, `ns_proxy.Tcp.RetransSegs` 33166, `ns_upstream.TcpExt.PruneCalled` 1 |
| `concord_tun_system_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 161, `ns_proxy.Tcp.RetransSegs` 2 |
| `honk_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6723, `ns_proxy.Tcp.RetransSegs` 894, `ns_upstream.Tcp.RetransSegs` 24 |
| `singbox_ebpf_vless_tls` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 431 |
| `singbox_ebpf_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6802, `ns_proxy.Tcp.RetransSegs` 1351, `ns_upstream.Tcp.RetransSegs` 5610, `ns_upstream.TcpExt.PruneCalled` 2 |
| `singbox_tun_go_vless_tls` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 334 |
| `singbox_tun_go_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2846, `ns_proxy.Tcp.RetransSegs` 1431, `ns_upstream.Tcp.RetransSegs` 4882, `ns_upstream.TcpExt.PruneCalled` 2 |
| `concord_tproxy_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3238, `ns_proxy.Tcp.RetransSegs` 195, `ns_upstream.Tcp.RetransSegs` 46 |
| `concord_tun_system_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2173, `ns_proxy.Tcp.RetransSegs` 71, `ns_upstream.Tcp.RetransSegs` 46 |
| `honk_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 9 |
| `honk_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7685, `ns_proxy.Tcp.RetransSegs` 474, `ns_upstream.Tcp.RetransSegs` 68 |
| `singbox_ebpf_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 345 |
| `singbox_ebpf_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6843, `ns_proxy.Tcp.RetransSegs` 2105, `ns_upstream.Tcp.RetransSegs` 4272, `ns_upstream.TcpExt.PruneCalled` 8 |
| `singbox_tun_go_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 313 |
| `singbox_tun_go_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2729, `ns_proxy.Tcp.RetransSegs` 1487, `ns_upstream.Tcp.RetransSegs` 4748, `ns_upstream.TcpExt.PruneCalled` 4 |
| `concord_tproxy_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3621, `ns_proxy.Tcp.RetransSegs` 205, `ns_upstream.Tcp.RetransSegs` 128 |
| `concord_tun_system_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3518, `ns_proxy.Tcp.RetransSegs` 85, `ns_upstream.Tcp.RetransSegs` 50 |
| `honk_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6499, `ns_proxy.Tcp.RetransSegs` 1326, `ns_upstream.Tcp.RetransSegs` 30 |
| `singbox_ebpf_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 210 |
| `singbox_ebpf_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2911, `ns_proxy.Tcp.RetransSegs` 1132, `ns_upstream.Tcp.RetransSegs` 5436 |
| `singbox_tun_go_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 261 |
| `singbox_tun_go_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 1871, `ns_proxy.Tcp.RetransSegs` 1007, `ns_upstream.Tcp.RetransSegs` 5016 |
| `concord_tproxy_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4981, `ns_proxy.Tcp.RetransSegs` 888, `ns_upstream.Tcp.RetransSegs` 30 |
| `concord_tun_system_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 28 |
| `concord_tun_system_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6025, `ns_proxy.Tcp.RetransSegs` 67, `ns_upstream.Tcp.RetransSegs` 51 |
| `honk_ss_2022` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 25 |
| `honk_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6687, `ns_proxy.Tcp.RetransSegs` 1678, `ns_upstream.Tcp.RetransSegs` 14 |
| `singbox_ebpf_ss_2022` | `tcp_1stream` | `ns_upstream.TcpExt.PruneCalled` 2 |
| `singbox_ebpf_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6798, `ns_proxy.Tcp.RetransSegs` 1665, `ns_upstream.Tcp.RetransSegs` 1316, `ns_upstream.TcpExt.PruneCalled` 4 |
| `singbox_tun_go_ss_2022` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 3, `ns_upstream.TcpExt.PruneCalled` 3 |
| `singbox_tun_go_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3514, `ns_proxy.Tcp.RetransSegs` 1482, `ns_upstream.Tcp.RetransSegs` 3259 |
| `concord_tproxy_ss_2022` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 2 |
| `concord_tproxy_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5876, `ns_proxy.Tcp.RetransSegs` 1497, `ns_upstream.Tcp.RetransSegs` 72 |
| `concord_tun_system_ss_2022` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 466 |
| `concord_tun_system_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4032, `ns_proxy.Tcp.RetransSegs` 95, `ns_upstream.Tcp.RetransSegs` 29 |
| `honk_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6594, `ns_proxy.Tcp.RetransSegs` 1046, `ns_upstream.Tcp.RetransSegs` 21 |
| `singbox_ebpf_snell_v6` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 11 |
| `singbox_ebpf_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6072, `ns_proxy.Tcp.RetransSegs` 290, `ns_upstream.Tcp.RetransSegs` 47 |
| `singbox_tun_go_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3823, `ns_proxy.Tcp.RetransSegs` 366, `ns_upstream.Tcp.RetransSegs` 32 |
| `concord_tproxy_snell_v6` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 1 |
| `concord_tproxy_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5197, `ns_proxy.Tcp.RetransSegs` 661, `ns_upstream.Tcp.RetransSegs` 7 |
| `concord_tun_system_snell_v6` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 12 |
| `concord_tun_system_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 1123, `ns_proxy.Tcp.RetransSegs` 133, `ns_upstream.Tcp.RetransSegs` 56 |
| `honk_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 316 |
| `honk_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5458 |
| `singbox_ebpf_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 12 |
| `singbox_tun_go_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 201 |
| `singbox_tun_go_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 12 |
| `concord_tproxy_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 467, `ns_upstream.Tcp.RetransSegs` 23 |
| `concord_tproxy_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2142 |
| `concord_tun_system_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 273, `ns_upstream.Tcp.RetransSegs` 12 |
| `concord_tun_system_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 525 |
