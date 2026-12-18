# honk vs sing-box vs concord Benchmark Comparison

- **honk-core binary**: `28.25 MiB` | **sing-box binary**: `87.36 MiB` (`sing-box version testing-ebpf-feea104`) | **concord binary**: `36.00 MiB` (`main-0b9ec3d`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns
- **Upstream Mode**: `dual-end (honk↔honk vs sing-box↔sing-box; snell_v6→honk)`

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | TCP CPU% | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | UDP CPU% | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 88.5 | 49.55 | 49.64 | 132.689 | 0.1 | 188030.6 / 2.84 | 30816.8 | 57255.7 / 0.815 | 0.2 | 85618.0 (0.815) | 37.95 |
| `singbox_ebpf_socket_assign_direct` | 135.3 | 64.9 | 114.93 | 68.374 | 81.8 | 123080.8 / 2.75 | 7912.7 | 72922.7 / 0.903 | 145.2 | 37622.8 (1.065) | 105.79 |
| `singbox_tun_go_direct` | 201.0 | 62.03 | 84.28 | 65.206 | 85.1 | 114485.5 / 2.92 | 6290.6 | 70083.4 / 1.155 | 48.4 | 36358.4 (0.768) | 84.28 |
| `concord_tproxy_direct` | 26.2 | 17.56 | 27.28 | 64.694 | 76.7 | 124176.1 / 2.46 | 11796.1 | 55382.3 / 0.874 | 51.0 | 70692.8 (0.597) | 19.38 |
| `concord_tun_system_direct` | 23.6 | 18.9 | 48.14 | 52.818 | 157.1 | 122730.8 / 3.36 | 20626.0 | 57014.8 / 0.867 | 57.1 | 66529.8 (0.709) | 24.95 |
| `honk_vless_tls` | 84.0 | 49.75 | 51.63 | 30.779 | 138.3 | 87350.4 / 3.33 | - | - | - | - | - |
| `singbox_ebpf_vless_tls` | 148.0 | 66.57 | 108.39 | 18.667 | 124.1 | 78773.2 / 3.92 | - | - | - | - | - |
| `singbox_tun_go_vless_tls` | 133.3 | 63.04 | 104.17 | 17.907 | 125.7 | 74942.9 / 4.14 | - | - | - | - | - |
| `concord_tproxy_vless_tls` | 23.4 | 20.96 | 26.76 | 18.631 | 181.1 | 87223.9 / 3.21 | - | - | - | - | - |
| `concord_tun_system_vless_tls` | 24.4 | 22.11 | 59.46 | 13.537 | 194.4 | 79798.6 / 3.28 | - | - | - | - | - |
| `honk_vless_vision` | 97.7 | 58.43 | 59.87 | 24.719 | 152.3 | 83507.7 / 3.34 | - | - | - | - | - |
| `singbox_ebpf_vless_vision` | 147.9 | 66.67 | 112.56 | 18.112 | 135.0 | 78026.8 / 3.99 | - | - | - | - | - |
| `singbox_tun_go_vless_vision` | 133.9 | 64.04 | 105.5 | 18.101 | 134.7 | 74491.7 / 4.19 | - | - | - | - | - |
| `concord_tproxy_vless_vision` | 23.1 | 20.95 | 27.06 | 18.557 | 178.9 | 85400.4 / 3.21 | - | - | - | - | - |
| `concord_tun_system_vless_vision` | 24.2 | 22.23 | 60.1 | 13.85 | 194.9 | 78496.2 / 3.33 | - | - | - | - | - |
| `honk_ss_aead` | 83.8 | 48.91 | 53.77 | 30.184 | 137.9 | 83687.8 / 3.32 | - | - | - | - | - |
| `singbox_ebpf_ss_aead` | 146.0 | 64.63 | 87.72 | 17.752 | 124.2 | 79188.8 / 3.8 | - | - | - | - | - |
| `singbox_tun_go_ss_aead` | 131.3 | 61.89 | 79.59 | 17.36 | 120.4 | 73576.1 / 4.09 | - | - | - | - | - |
| `concord_tproxy_ss_aead` | 23.1 | 19.04 | 22.07 | 27.67 | 148.7 | 84979.4 / 3.28 | - | - | - | - | - |
| `concord_tun_system_ss_aead` | 23.5 | 20.68 | 58.19 | 18.815 | 182.6 | 78899.4 / 3.32 | - | - | - | - | - |
| `honk_ss_2022` | 77.2 | 50.09 | 50.39 | 30.125 | 137.3 | 83563.9 / 3.32 | - | - | - | - | - |
| `singbox_ebpf_ss_2022` | 147.7 | 66.1 | 92.26 | 20.02 | 124.0 | 78245.1 / 3.82 | - | - | - | - | - |
| `singbox_tun_go_ss_2022` | 119.3 | 62.39 | 79.66 | 19.389 | 124.6 | 74255.9 / 4.04 | - | - | - | - | - |
| `concord_tproxy_ss_2022` | 22.6 | 19.42 | 23.41 | 31.334 | 139.3 | 84414.1 / 3.28 | - | - | - | - | - |
| `concord_tun_system_ss_2022` | 23.4 | 20.71 | 58.24 | 18.408 | 184.4 | 78626.9 / 3.31 | - | - | - | - | - |
| `honk_snell_v6` | 89.5 | 49.59 | 53.51 | 22.763 | 149.0 | 64414.6 / 4.15 | - | - | - | - | - |
| `singbox_ebpf_snell_v6` | 147.6 | 66.47 | 88.3 | 15.826 | 179.1 | 60294.7 / 5.05 | - | - | - | - | - |
| `singbox_tun_go_snell_v6` | 131.9 | 61.97 | 76.96 | 15.45 | 178.1 | 57766.4 / 5.36 | - | - | - | - | - |
| `concord_tproxy_snell_v6` | 23.8 | 19.25 | 23.95 | 21.42 | 155.5 | 61212.6 / 4.49 | - | - | - | - | - |
| `concord_tun_system_snell_v6` | 23.0 | 20.72 | 57.87 | 14.979 | 181.9 | 57836.2 / 4.74 | - | - | - | - | - |
| `honk_hy2` | 79.2 | 57.78 | 64.94 | 6.743 | 116.4 | 77659.4 / 3.24 | - | - | - | - | - |
| `singbox_ebpf_hy2` | 148.2 | 68.58 | 114.2 | 3.607 | 126.5 | 68426.1 / 3.76 | - | - | - | - | - |
| `singbox_tun_go_hy2` | 135.0 | 66.52 | 103.75 | 3.478 | 127.1 | 65916.7 / 3.93 | - | - | - | - | - |
| `concord_tproxy_hy2` | 24.8 | 21.62 | 38.5 | 3.652 | 119.0 | 76416.9 / 3.19 | - | - | - | - | - |
| `concord_tun_system_hy2` | 25.5 | 22.89 | 73.98 | 3.329 | 127.5 | 67476.8 / 3.51 | - | - | - | - | - |

## Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go | `concord` TProxy | `concord` TUN sys |
|---|---:|---:|---:|---:|---:|
| **Direct** | 132.69G / 188.0k / 49.6M | 68.37G / 123.1k / 114.9M | 65.21G / 114.5k / 84.3M | 64.69G / 124.2k / 27.3M | 52.82G / 122.7k / 48.1M |
| **VLESS+TLS** | 30.78G / 87.4k / 51.6M | 18.67G / 78.8k / 108.4M | 17.91G / 74.9k / 104.2M | 18.63G / 87.2k / 26.8M | 13.54G / 79.8k / 59.5M |
| **VLESS+Vision** | 24.72G / 83.5k / 59.9M | 18.11G / 78.0k / 112.6M | 18.10G / 74.5k / 105.5M | 18.56G / 85.4k / 27.1M | 13.85G / 78.5k / 60.1M |
| **SS AEAD** | 30.18G / 83.7k / 53.8M | 17.75G / 79.2k / 87.7M | 17.36G / 73.6k / 79.6M | 27.67G / 85.0k / 22.1M | 18.82G / 78.9k / 58.2M |
| **SS-2022** | 30.12G / 83.6k / 50.4M | 20.02G / 78.2k / 92.3M | 19.39G / 74.3k / 79.7M | 31.33G / 84.4k / 23.4M | 18.41G / 78.6k / 58.2M |
| **Snell v6** | 22.76G / 64.4k / 53.5M | 15.83G / 60.3k / 88.3M | 15.45G / 57.8k / 77.0M | 21.42G / 61.2k / 23.9M | 14.98G / 57.8k / 57.9M |
| **Hysteria2** | 6.74G / 77.7k / 64.9M | 3.61G / 68.4k / 114.2M | 3.48G / 65.9k / 103.8M | 3.65G / 76.4k / 38.5M | 3.33G / 67.5k / 74.0M |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +94.1% (honk better) | +52.8% (honk better) | -56.8% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +103.5% (honk better) | +64.2% (honk better) | -41.1% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +64.9% (honk better) | +10.9% (honk better) | -52.4% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +71.9% (honk better) | +16.6% (honk better) | -50.4% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box eBPF) | +36.5% (honk better) | +7.0% (honk better) | -46.8% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box TUN Go stack) | +36.6% (honk better) | +12.1% (honk better) | -43.3% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +70.0% (honk better) | +5.7% (honk better) | -38.7% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +73.9% (honk better) | +13.7% (honk better) | -32.4% (honk better) |
| Shadowsocks 2022 (honk eBPF vs sing-box eBPF) | +50.5% (honk better) | +6.8% (honk better) | -45.4% (honk better) |
| Shadowsocks 2022 (honk eBPF vs sing-box TUN Go stack) | +55.4% (honk better) | +12.5% (honk better) | -36.7% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +43.8% (honk better) | +6.8% (honk better) | -39.4% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +47.3% (honk better) | +11.5% (honk better) | -30.5% (honk better) |
| Hysteria2 (honk eBPF vs sing-box eBPF) | +86.9% (honk better) | +13.5% (honk better) | -43.1% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | +93.9% (honk better) | +17.8% (honk better) | -37.4% (honk better) |
| Direct (honk eBPF vs concord TProxy) | +105.1% (honk better) | +51.4% (honk better) | +82.0% (concord better) |
| Direct (honk eBPF vs concord TUN system) | +151.2% (honk better) | +53.2% (honk better) | +3.1% (concord better) |
| VLESS+TLS (honk eBPF vs concord TProxy) | +65.2% (honk better) | +0.1% (honk better) | +92.9% (concord better) |
| VLESS+TLS (honk eBPF vs concord TUN system) | +127.4% (honk better) | +9.5% (honk better) | -13.2% (honk better) |
| VLESS+Vision (honk eBPF vs concord TProxy) | +33.2% (honk better) | -2.2% (concord better) | +121.2% (concord better) |
| VLESS+Vision (honk eBPF vs concord TUN system) | +78.5% (honk better) | +6.4% (honk better) | -0.4% (honk better) |
| Shadowsocks AEAD (honk eBPF vs concord TProxy) | +9.1% (honk better) | -1.5% (concord better) | +143.6% (concord better) |
| Shadowsocks AEAD (honk eBPF vs concord TUN system) | +60.4% (honk better) | +6.1% (honk better) | -7.6% (honk better) |
| Shadowsocks 2022 (honk eBPF vs concord TProxy) | -3.9% (concord better) | -1.0% (concord better) | +115.2% (concord better) |
| Shadowsocks 2022 (honk eBPF vs concord TUN system) | +63.7% (honk better) | +6.3% (honk better) | -13.5% (honk better) |
| Snell v6 (honk eBPF vs concord TProxy) | +6.3% (honk better) | +5.2% (honk better) | +123.4% (concord better) |
| Snell v6 (honk eBPF vs concord TUN system) | +52.0% (honk better) | +11.4% (honk better) | -7.5% (honk better) |
| Hysteria2 (honk eBPF vs concord TProxy) | +84.6% (honk better) | +1.6% (honk better) | +68.7% (concord better) |
| Hysteria2 (honk eBPF vs concord TUN system) | +102.6% (honk better) | +15.1% (honk better) | -12.2% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "concord tp direct", "concord tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "concord tp vless", "concord tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "concord tp vision", "concord tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "concord tp ss", "concord tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "concord tp ss2022", "concord tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "concord tp snell6", "concord tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "concord tp hy2", "concord tun hy2"]
  y-axis "Gbps" 0 --> 166
  bar [132.689, 68.374, 65.206, 64.694, 52.818, 30.779, 18.667, 17.907, 18.631, 13.537, 24.719, 18.112, 18.101, 18.557, 13.85, 30.184, 17.752, 17.36, 27.67, 18.815, 30.125, 20.02, 19.389, 31.334, 18.408, 22.763, 15.826, 15.45, 21.42, 14.979, 6.743, 3.607, 3.478, 3.652, 3.329]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "concord tp direct", "concord tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "concord tp vless", "concord tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "concord tp vision", "concord tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "concord tp ss", "concord tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "concord tp ss2022", "concord tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "concord tp snell6", "concord tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "concord tp hy2", "concord tun hy2"]
  y-axis "MiB" 0 --> 143
  bar [49.64, 114.93, 84.28, 27.28, 48.14, 51.63, 108.39, 104.17, 26.76, 59.46, 59.87, 112.56, 105.5, 27.06, 60.1, 53.77, 87.72, 79.59, 22.07, 58.19, 50.39, 92.26, 79.66, 23.41, 58.24, 53.51, 88.3, 76.96, 23.95, 57.87, 64.94, 114.2, 103.75, 38.5, 73.98]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "concord tp direct", "concord tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "concord tp vless", "concord tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "concord tp vision", "concord tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "concord tp ss", "concord tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "concord tp ss2022", "concord tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "concord tp snell6", "concord tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "concord tp hy2", "concord tun hy2"]
  y-axis "Req/sec" 0 --> 225636
  bar [188030.6, 123080.8, 114485.5, 124176.1, 122730.8, 87350.4, 78773.2, 74942.9, 87223.9, 79798.6, 83507.7, 78026.8, 74491.7, 85400.4, 78496.2, 83687.8, 79188.8, 73576.1, 84979.4, 78899.4, 83563.9, 78245.1, 74255.9, 84414.1, 78626.9, 64414.6, 60294.7, 57766.4, 61212.6, 57836.2, 77659.4, 68426.1, 65916.7, 76416.9, 67476.8]
```

## Kernel Drop Counters (delta per iperf run)

| Scenario | Test | Non-zero counters |
|---|---|---|
| `honk_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2164 |
| `singbox_ebpf_socket_assign_direct` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 668 |
| `singbox_ebpf_socket_assign_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 45648, `ns_proxy.Tcp.RetransSegs` 7145 |
| `singbox_tun_go_direct` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 510, `ns_proxy.Tcp.RetransSegs` 186 |
| `singbox_tun_go_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 846, `ns_proxy.Tcp.RetransSegs` 25005, `ns_upstream.TcpExt.PruneCalled` 3 |
| `concord_tproxy_direct` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 45, `ns_proxy.Tcp.RetransSegs` 3 |
| `concord_tproxy_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 1225, `ns_proxy.Tcp.RetransSegs` 26647, `ns_upstream.TcpExt.PruneCalled` 10 |
| `concord_tun_system_direct` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 2035 |
| `concord_tun_system_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2, `ns_proxy.Tcp.RetransSegs` 3 |
| `honk_vless_tls` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 1, `ns_upstream.Tcp.RetransSegs` 17 |
| `honk_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7050, `ns_proxy.Tcp.RetransSegs` 1593, `ns_upstream.Tcp.RetransSegs` 18 |
| `singbox_ebpf_vless_tls` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 390 |
| `singbox_ebpf_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6560, `ns_proxy.Tcp.RetransSegs` 1223, `ns_upstream.Tcp.RetransSegs` 6823 |
| `singbox_tun_go_vless_tls` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 102, `ns_upstream.Tcp.RetransSegs` 512 |
| `singbox_tun_go_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2686, `ns_proxy.Tcp.RetransSegs` 2258, `ns_upstream.Tcp.RetransSegs` 6866, `ns_upstream.TcpExt.PruneCalled` 3 |
| `concord_tproxy_vless_tls` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 34 |
| `concord_tproxy_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4525, `ns_proxy.Tcp.RetransSegs` 173, `ns_upstream.Tcp.RetransSegs` 30 |
| `concord_tun_system_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4327, `ns_proxy.Tcp.RetransSegs` 73, `ns_upstream.Tcp.RetransSegs` 50 |
| `honk_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 5 |
| `honk_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7416, `ns_proxy.Tcp.RetransSegs` 448, `ns_upstream.Tcp.RetransSegs` 106 |
| `singbox_ebpf_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 347 |
| `singbox_ebpf_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7077, `ns_proxy.Tcp.RetransSegs` 2104, `ns_upstream.Tcp.RetransSegs` 6366 |
| `singbox_tun_go_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 373 |
| `singbox_tun_go_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2698, `ns_proxy.Tcp.RetransSegs` 1450, `ns_upstream.Tcp.RetransSegs` 5469 |
| `concord_tproxy_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3671, `ns_proxy.Tcp.RetransSegs` 209, `ns_upstream.Tcp.RetransSegs` 41 |
| `concord_tun_system_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 8757, `ns_proxy.Tcp.RetransSegs` 61, `ns_upstream.Tcp.RetransSegs` 42 |
| `honk_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 158 |
| `honk_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6387, `ns_proxy.Tcp.RetransSegs` 1581, `ns_upstream.Tcp.RetransSegs` 23 |
| `singbox_ebpf_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 198 |
| `singbox_ebpf_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3477, `ns_proxy.Tcp.RetransSegs` 2087, `ns_upstream.Tcp.RetransSegs` 7016 |
| `singbox_tun_go_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 214 |
| `singbox_tun_go_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 1872, `ns_proxy.Tcp.RetransSegs` 926, `ns_upstream.Tcp.RetransSegs` 5263 |
| `concord_tproxy_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 48 |
| `concord_tproxy_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4681, `ns_proxy.Tcp.RetransSegs` 671, `ns_upstream.Tcp.RetransSegs` 37 |
| `concord_tun_system_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 80 |
| `concord_tun_system_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7056, `ns_proxy.Tcp.RetransSegs` 52, `ns_upstream.Tcp.RetransSegs` 49 |
| `honk_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6910, `ns_proxy.Tcp.RetransSegs` 2355, `ns_upstream.Tcp.RetransSegs` 16 |
| `singbox_ebpf_ss_2022` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 16, `ns_upstream.TcpExt.PruneCalled` 1 |
| `singbox_ebpf_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6707, `ns_proxy.Tcp.RetransSegs` 2634, `ns_upstream.Tcp.RetransSegs` 2560, `ns_upstream.TcpExt.PruneCalled` 3 |
| `singbox_tun_go_ss_2022` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 168 |
| `singbox_tun_go_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3475, `ns_proxy.Tcp.RetransSegs` 1290, `ns_upstream.Tcp.RetransSegs` 3218, `ns_upstream.TcpExt.PruneCalled` 2 |
| `concord_tproxy_ss_2022` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 43 |
| `concord_tproxy_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6384, `ns_proxy.Tcp.RetransSegs` 1165, `ns_upstream.Tcp.RetransSegs` 31 |
| `concord_tun_system_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6619, `ns_proxy.Tcp.RetransSegs` 84, `ns_upstream.Tcp.RetransSegs` 24 |
| `honk_snell_v6` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 1 |
| `honk_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6176, `ns_proxy.Tcp.RetransSegs` 1256, `ns_upstream.Tcp.RetransSegs` 20 |
| `singbox_ebpf_snell_v6` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 2 |
| `singbox_ebpf_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6064, `ns_proxy.Tcp.RetransSegs` 259, `ns_upstream.Tcp.RetransSegs` 33 |
| `singbox_tun_go_snell_v6` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 6 |
| `singbox_tun_go_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3706, `ns_proxy.Tcp.RetransSegs` 771, `ns_upstream.Tcp.RetransSegs` 46 |
| `concord_tproxy_snell_v6` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 2 |
| `concord_tproxy_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5500, `ns_proxy.Tcp.RetransSegs` 721, `ns_upstream.Tcp.RetransSegs` 35 |
| `concord_tun_system_snell_v6` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 29 |
| `concord_tun_system_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2216, `ns_proxy.Tcp.RetransSegs` 128, `ns_upstream.Tcp.RetransSegs` 63 |
| `honk_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 378, `ns_upstream.Tcp.RetransSegs` 1 |
| `honk_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5709 |
| `singbox_ebpf_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 9 |
| `singbox_tun_go_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 12 |
| `concord_tproxy_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 367, `ns_upstream.Tcp.RetransSegs` 31 |
| `concord_tproxy_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2081 |
| `concord_tun_system_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 152 |
| `concord_tun_system_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 26 |
