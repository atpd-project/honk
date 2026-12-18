# honk vs sing-box vs concord Benchmark Comparison

- **honk-core binary**: `28.26 MiB` | **sing-box binary**: `87.36 MiB` (`sing-box version testing-ebpf-feea104`) | **concord binary**: `36.00 MiB` (`main-0b9ec3d`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns
- **Upstream Mode**: `dual-end (honk↔honk vs sing-box↔sing-box; snell_v6→honk)`

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | TCP CPU% | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | UDP CPU% | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 82.9 | 42.09 | 54.57 | 129.89 | 0.1 | 186338.7 / 2.88 | 26052.3 | 56795.9 / 0.824 | 0.2 | 89954.9 (0.81) | 38.23 |
| `singbox_ebpf_socket_assign_direct` | 146.3 | 65.41 | 114.75 | 63.68 | 80.4 | 119953.6 / 2.99 | 7662.8 | 70238.0 / 1.02 | 147.7 | 36330.4 (1.056) | 104.7 |
| `singbox_tun_go_direct` | 202.1 | 61.5 | 85.03 | 61.762 | 85.5 | 111556.0 / 3.06 | 6079.8 | 69950.3 / 1.215 | 49.5 | 36162.8 (0.795) | 85.03 |
| `concord_tproxy_direct` | 24.5 | 17.77 | 27.43 | 62.62 | 79.4 | 120777.2 / 2.6 | 11339.0 | 55218.3 / 0.899 | 51.7 | 69363.3 (0.587) | 19.54 |
| `concord_tun_system_direct` | 24.4 | 18.93 | 47.95 | 51.584 | 157.3 | 118667.1 / 3.71 | 19913.8 | 55298.3 / 0.909 | 56.2 | 68376.8 (0.668) | 24.59 |
| `honk_vless_tls` | 86.4 | 59.33 | 60.98 | 27.183 | 137.9 | 84612.4 / 3.48 | - | - | - | - | - |
| `singbox_ebpf_vless_tls` | 154.0 | 66.77 | 112.11 | 16.924 | 123.9 | 75416.8 / 4.2 | - | - | - | - | - |
| `singbox_tun_go_vless_tls` | 137.1 | 62.77 | 101.11 | 16.443 | 124.1 | 72154.0 / 4.27 | - | - | - | - | - |
| `concord_tproxy_vless_tls` | 24.4 | 20.8 | 26.83 | 17.287 | 179.2 | 84559.4 / 3.33 | - | - | - | - | - |
| `concord_tun_system_vless_tls` | 25.2 | 22.27 | 59.48 | 12.841 | 194.8 | 79038.8 / 3.29 | - | - | - | - | - |
| `honk_vless_vision` | 87.1 | 48.88 | 54.96 | 24.082 | 151.2 | 81553.9 / 3.4 | - | - | - | - | - |
| `singbox_ebpf_vless_vision` | 136.5 | 66.49 | 114.64 | 16.93 | 136.4 | 76544.6 / 4.04 | - | - | - | - | - |
| `singbox_tun_go_vless_vision` | 135.6 | 63.17 | 99.79 | 15.937 | 135.5 | 71979.0 / 4.31 | - | - | - | - | - |
| `concord_tproxy_vless_vision` | 24.2 | 20.54 | 26.29 | 16.856 | 178.3 | 83263.7 / 3.29 | - | - | - | - | - |
| `concord_tun_system_vless_vision` | 24.1 | 22.49 | 60.22 | 12.692 | 193.3 | 76844.7 / 3.42 | - | - | - | - | - |
| `honk_ss_aead` | 86.1 | 49.74 | 52.09 | 27.76 | 137.3 | 82404.3 / 3.37 | - | - | - | - | - |
| `singbox_ebpf_ss_aead` | 147.4 | 65.71 | 88.4 | 16.812 | 123.0 | 76138.9 / 3.95 | - | - | - | - | - |
| `singbox_tun_go_ss_aead` | 121.8 | 61.79 | 78.68 | 16.464 | 121.2 | 72351.2 / 4.16 | - | - | - | - | - |
| `concord_tproxy_ss_aead` | 23.6 | 19.1 | 22.04 | 26.611 | 148.3 | 83703.6 / 3.32 | - | - | - | - | - |
| `concord_tun_system_ss_aead` | 23.8 | 20.71 | 58.32 | 18.609 | 179.8 | 78159.1 / 3.34 | - | - | - | - | - |
| `honk_ss_2022` | 82.2 | 42.16 | 45.15 | 29.764 | 136.5 | 82147.8 / 3.32 | - | - | - | - | - |
| `singbox_ebpf_ss_2022` | 148.2 | 66.07 | 90.34 | 19.304 | 123.8 | 76813.7 / 3.87 | - | - | - | - | - |
| `singbox_tun_go_ss_2022` | 132.5 | 62.55 | 80.95 | 18.35 | 124.6 | 72028.7 / 4.18 | - | - | - | - | - |
| `concord_tproxy_ss_2022` | 23.9 | 19.26 | 23.25 | 28.144 | 138.4 | 82449.1 / 3.39 | - | - | - | - | - |
| `concord_tun_system_ss_2022` | 24.3 | 20.62 | 58.12 | 17.048 | 184.1 | 77238.4 / 3.4 | - | - | - | - | - |
| `honk_snell_v6` | 93.4 | 55.41 | 59.33 | 21.088 | 147.6 | 63013.7 / 4.24 | - | - | - | - | - |
| `singbox_ebpf_snell_v6` | 149.5 | 65.42 | 85.69 | 15.225 | 177.7 | 59013.2 / 5.21 | - | - | - | - | - |
| `singbox_tun_go_snell_v6` | 119.2 | 63.31 | 78.08 | 15.045 | 176.5 | 56666.8 / 5.43 | - | - | - | - | - |
| `concord_tproxy_snell_v6` | 23.1 | 19.3 | 23.67 | 21.25 | 155.4 | 60616.2 / 4.52 | - | - | - | - | - |
| `concord_tun_system_snell_v6` | 23.9 | 20.62 | 58.01 | 14.211 | 182.1 | 57046.8 / 4.78 | - | - | - | - | - |
| `honk_hy2` | 87.0 | 57.16 | 66.37 | 6.353 | 118.2 | 76661.4 / 3.27 | - | - | - | - | - |
| `singbox_ebpf_hy2` | 137.5 | 69.1 | 115.23 | 3.488 | 123.7 | 65454.7 / 4.21 | - | - | - | - | - |
| `singbox_tun_go_hy2` | 135.6 | 65.41 | 100.9 | 3.363 | 123.6 | 63684.7 / 4.21 | - | - | - | - | - |
| `concord_tproxy_hy2` | 25.5 | 22.13 | 38.95 | 3.581 | 118.3 | 73401.3 / 3.58 | - | - | - | - | - |
| `concord_tun_system_hy2` | 26.1 | 23.36 | 74.26 | 3.291 | 127.7 | 66906.1 / 3.55 | - | - | - | - | - |

## Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go | `concord` TProxy | `concord` TUN sys |
|---|---:|---:|---:|---:|---:|
| **Direct** | 129.89G / 186.3k / 54.6M | 63.68G / 120.0k / 114.8M | 61.76G / 111.6k / 85.0M | 62.62G / 120.8k / 27.4M | 51.58G / 118.7k / 48.0M |
| **VLESS+TLS** | 27.18G / 84.6k / 61.0M | 16.92G / 75.4k / 112.1M | 16.44G / 72.2k / 101.1M | 17.29G / 84.6k / 26.8M | 12.84G / 79.0k / 59.5M |
| **VLESS+Vision** | 24.08G / 81.6k / 55.0M | 16.93G / 76.5k / 114.6M | 15.94G / 72.0k / 99.8M | 16.86G / 83.3k / 26.3M | 12.69G / 76.8k / 60.2M |
| **SS AEAD** | 27.76G / 82.4k / 52.1M | 16.81G / 76.1k / 88.4M | 16.46G / 72.4k / 78.7M | 26.61G / 83.7k / 22.0M | 18.61G / 78.2k / 58.3M |
| **SS-2022** | 29.76G / 82.1k / 45.1M | 19.30G / 76.8k / 90.3M | 18.35G / 72.0k / 81.0M | 28.14G / 82.4k / 23.2M | 17.05G / 77.2k / 58.1M |
| **Snell v6** | 21.09G / 63.0k / 59.3M | 15.22G / 59.0k / 85.7M | 15.04G / 56.7k / 78.1M | 21.25G / 60.6k / 23.7M | 14.21G / 57.0k / 58.0M |
| **Hysteria2** | 6.35G / 76.7k / 66.4M | 3.49G / 65.5k / 115.2M | 3.36G / 63.7k / 100.9M | 3.58G / 73.4k / 39.0M | 3.29G / 66.9k / 74.3M |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +104.0% (honk better) | +55.3% (honk better) | -52.4% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +110.3% (honk better) | +67.0% (honk better) | -35.8% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +60.6% (honk better) | +12.2% (honk better) | -45.6% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +65.3% (honk better) | +17.3% (honk better) | -39.7% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box eBPF) | +42.2% (honk better) | +6.5% (honk better) | -52.1% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box TUN Go stack) | +51.1% (honk better) | +13.3% (honk better) | -44.9% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +65.1% (honk better) | +8.2% (honk better) | -41.1% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +68.6% (honk better) | +13.9% (honk better) | -33.8% (honk better) |
| Shadowsocks 2022 (honk eBPF vs sing-box eBPF) | +54.2% (honk better) | +6.9% (honk better) | -50.0% (honk better) |
| Shadowsocks 2022 (honk eBPF vs sing-box TUN Go stack) | +62.2% (honk better) | +14.0% (honk better) | -44.2% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +38.5% (honk better) | +6.8% (honk better) | -30.8% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +40.2% (honk better) | +11.2% (honk better) | -24.0% (honk better) |
| Hysteria2 (honk eBPF vs sing-box eBPF) | +82.1% (honk better) | +17.1% (honk better) | -42.4% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | +88.9% (honk better) | +20.4% (honk better) | -34.2% (honk better) |
| Direct (honk eBPF vs concord TProxy) | +107.4% (honk better) | +54.3% (honk better) | +98.9% (concord better) |
| Direct (honk eBPF vs concord TUN system) | +151.8% (honk better) | +57.0% (honk better) | +13.8% (concord better) |
| VLESS+TLS (honk eBPF vs concord TProxy) | +57.2% (honk better) | +0.1% (honk better) | +127.3% (concord better) |
| VLESS+TLS (honk eBPF vs concord TUN system) | +111.7% (honk better) | +7.1% (honk better) | +2.5% (concord better) |
| VLESS+Vision (honk eBPF vs concord TProxy) | +42.9% (honk better) | -2.1% (concord better) | +109.1% (concord better) |
| VLESS+Vision (honk eBPF vs concord TUN system) | +89.7% (honk better) | +6.1% (honk better) | -8.7% (honk better) |
| Shadowsocks AEAD (honk eBPF vs concord TProxy) | +4.3% (honk better) | -1.6% (concord better) | +136.3% (concord better) |
| Shadowsocks AEAD (honk eBPF vs concord TUN system) | +49.2% (honk better) | +5.4% (honk better) | -10.7% (honk better) |
| Shadowsocks 2022 (honk eBPF vs concord TProxy) | +5.8% (honk better) | -0.4% (concord better) | +94.2% (concord better) |
| Shadowsocks 2022 (honk eBPF vs concord TUN system) | +74.6% (honk better) | +6.4% (honk better) | -22.3% (honk better) |
| Snell v6 (honk eBPF vs concord TProxy) | -0.8% (concord better) | +4.0% (honk better) | +150.7% (concord better) |
| Snell v6 (honk eBPF vs concord TUN system) | +48.4% (honk better) | +10.5% (honk better) | +2.3% (concord better) |
| Hysteria2 (honk eBPF vs concord TProxy) | +77.4% (honk better) | +4.4% (honk better) | +70.4% (concord better) |
| Hysteria2 (honk eBPF vs concord TUN system) | +93.0% (honk better) | +14.6% (honk better) | -10.6% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "concord tp direct", "concord tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "concord tp vless", "concord tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "concord tp vision", "concord tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "concord tp ss", "concord tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "concord tp ss2022", "concord tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "concord tp snell6", "concord tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "concord tp hy2", "concord tun hy2"]
  y-axis "Gbps" 0 --> 163
  bar [129.89, 63.68, 61.762, 62.62, 51.584, 27.183, 16.924, 16.443, 17.287, 12.841, 24.082, 16.93, 15.937, 16.856, 12.692, 27.76, 16.812, 16.464, 26.611, 18.609, 29.764, 19.304, 18.35, 28.144, 17.048, 21.088, 15.225, 15.045, 21.25, 14.211, 6.353, 3.488, 3.363, 3.581, 3.291]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "concord tp direct", "concord tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "concord tp vless", "concord tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "concord tp vision", "concord tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "concord tp ss", "concord tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "concord tp ss2022", "concord tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "concord tp snell6", "concord tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "concord tp hy2", "concord tun hy2"]
  y-axis "MiB" 0 --> 144
  bar [54.57, 114.75, 85.03, 27.43, 47.95, 60.98, 112.11, 101.11, 26.83, 59.48, 54.96, 114.64, 99.79, 26.29, 60.22, 52.09, 88.4, 78.68, 22.04, 58.32, 45.15, 90.34, 80.95, 23.25, 58.12, 59.33, 85.69, 78.08, 23.67, 58.01, 66.37, 115.23, 100.9, 38.95, 74.26]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "concord tp direct", "concord tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "concord tp vless", "concord tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "concord tp vision", "concord tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "concord tp ss", "concord tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "concord tp ss2022", "concord tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "concord tp snell6", "concord tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "concord tp hy2", "concord tun hy2"]
  y-axis "Req/sec" 0 --> 223606
  bar [186338.7, 119953.6, 111556.0, 120777.2, 118667.1, 84612.4, 75416.8, 72154.0, 84559.4, 79038.8, 81553.9, 76544.6, 71979.0, 83263.7, 76844.7, 82404.3, 76138.9, 72351.2, 83703.6, 78159.1, 82147.8, 76813.7, 72028.7, 82449.1, 77238.4, 63013.7, 59013.2, 56666.8, 60616.2, 57046.8, 76661.4, 65454.7, 63684.7, 73401.3, 66906.1]
```

## Kernel Drop Counters (delta per iperf run)

| Scenario | Test | Non-zero counters |
|---|---|---|
| `honk_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3683 |
| `singbox_ebpf_socket_assign_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 751, `ns_proxy.Tcp.RetransSegs` 9998 |
| `singbox_tun_go_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 10661, `ns_proxy.Tcp.RetransSegs` 15767, `ns_upstream.TcpExt.PruneCalled` 12 |
| `concord_tproxy_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 35379, `ns_proxy.Tcp.RetransSegs` 22604, `ns_upstream.TcpExt.PruneCalled` 2 |
| `concord_tun_system_direct` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 1070 |
| `concord_tun_system_direct` | `tcp_8stream` | `ns_proxy.Tcp.RetransSegs` 7 |
| `honk_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6728, `ns_proxy.Tcp.RetransSegs` 1586, `ns_upstream.Tcp.RetransSegs` 22 |
| `singbox_ebpf_vless_tls` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 322 |
| `singbox_ebpf_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6920, `ns_proxy.Tcp.RetransSegs` 1679, `ns_upstream.Tcp.RetransSegs` 4467, `ns_upstream.TcpExt.PruneCalled` 1 |
| `singbox_tun_go_vless_tls` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 378 |
| `singbox_tun_go_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2896, `ns_proxy.Tcp.RetransSegs` 1181, `ns_upstream.Tcp.RetransSegs` 5518 |
| `concord_tproxy_vless_tls` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 2 |
| `concord_tproxy_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4149, `ns_proxy.Tcp.RetransSegs` 188, `ns_upstream.Tcp.RetransSegs` 26 |
| `concord_tun_system_vless_tls` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 6 |
| `concord_tun_system_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4655, `ns_proxy.Tcp.RetransSegs` 64, `ns_upstream.Tcp.RetransSegs` 23 |
| `honk_vless_vision` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 1, `ns_upstream.Tcp.RetransSegs` 43 |
| `honk_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7621, `ns_proxy.Tcp.RetransSegs` 587, `ns_upstream.Tcp.RetransSegs` 49 |
| `singbox_ebpf_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 563 |
| `singbox_ebpf_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6735, `ns_proxy.Tcp.RetransSegs` 1832, `ns_upstream.Tcp.RetransSegs` 6072 |
| `singbox_tun_go_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 279 |
| `singbox_tun_go_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2476, `ns_proxy.Tcp.RetransSegs` 1498, `ns_upstream.Tcp.RetransSegs` 3734, `ns_upstream.TcpExt.PruneCalled` 1 |
| `concord_tproxy_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2363, `ns_proxy.Tcp.RetransSegs` 180, `ns_upstream.Tcp.RetransSegs` 63 |
| `concord_tun_system_vless_vision` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 193 |
| `concord_tun_system_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 1562, `ns_proxy.Tcp.RetransSegs` 65, `ns_upstream.Tcp.RetransSegs` 37 |
| `honk_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 4 |
| `honk_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6705, `ns_proxy.Tcp.RetransSegs` 1620, `ns_upstream.Tcp.RetransSegs` 47 |
| `singbox_ebpf_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 222 |
| `singbox_ebpf_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3412, `ns_proxy.Tcp.RetransSegs` 772, `ns_upstream.Tcp.RetransSegs` 5895 |
| `singbox_tun_go_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 333 |
| `singbox_tun_go_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 1917, `ns_proxy.Tcp.RetransSegs` 1165, `ns_upstream.Tcp.RetransSegs` 5712, `ns_upstream.TcpExt.PruneCalled` 2 |
| `concord_tproxy_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 37 |
| `concord_tproxy_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4621, `ns_proxy.Tcp.RetransSegs` 838, `ns_upstream.Tcp.RetransSegs` 28 |
| `concord_tun_system_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 25 |
| `concord_tun_system_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7730, `ns_proxy.Tcp.RetransSegs` 79, `ns_upstream.Tcp.RetransSegs` 34 |
| `honk_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6667, `ns_proxy.Tcp.RetransSegs` 788, `ns_upstream.Tcp.RetransSegs` 27 |
| `singbox_ebpf_ss_2022` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 99 |
| `singbox_ebpf_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6431, `ns_proxy.Tcp.RetransSegs` 1883, `ns_upstream.Tcp.RetransSegs` 2862, `ns_upstream.TcpExt.PruneCalled` 2 |
| `singbox_tun_go_ss_2022` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 28 |
| `singbox_tun_go_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3374, `ns_proxy.Tcp.RetransSegs` 3240, `ns_upstream.Tcp.RetransSegs` 2328 |
| `concord_tproxy_ss_2022` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 10 |
| `concord_tproxy_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5838, `ns_proxy.Tcp.RetransSegs` 1124, `ns_upstream.Tcp.RetransSegs` 31 |
| `concord_tun_system_ss_2022` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 395 |
| `concord_tun_system_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5791, `ns_proxy.Tcp.RetransSegs` 101, `ns_upstream.Tcp.RetransSegs` 68 |
| `honk_snell_v6` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 11 |
| `honk_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6262, `ns_proxy.Tcp.RetransSegs` 815, `ns_upstream.Tcp.RetransSegs` 8 |
| `singbox_ebpf_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5938, `ns_proxy.Tcp.RetransSegs` 274, `ns_upstream.Tcp.RetransSegs` 46 |
| `singbox_tun_go_snell_v6` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 18 |
| `singbox_tun_go_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3502, `ns_proxy.Tcp.RetransSegs` 339, `ns_upstream.Tcp.RetransSegs` 43 |
| `concord_tproxy_snell_v6` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 6 |
| `concord_tproxy_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5683, `ns_proxy.Tcp.RetransSegs` 776, `ns_upstream.Tcp.RetransSegs` 12 |
| `concord_tun_system_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6438, `ns_proxy.Tcp.RetransSegs` 147, `ns_upstream.Tcp.RetransSegs` 61 |
| `honk_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 354, `ns_upstream.Tcp.RetransSegs` 18 |
| `honk_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6039 |
| `singbox_ebpf_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6 |
| `singbox_tun_go_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 11 |
| `concord_tproxy_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 440, `ns_upstream.Tcp.RetransSegs` 14 |
| `concord_tproxy_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 1853 |
| `concord_tun_system_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 150, `ns_upstream.Tcp.RetransSegs` 6 |
| `concord_tun_system_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 555 |
