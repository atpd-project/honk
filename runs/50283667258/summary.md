# honk vs sing-box vs concord Benchmark Comparison

- **honk-core binary**: `28.09 MiB` | **sing-box binary**: `87.36 MiB` (`sing-box version testing-ebpf-feea104`) | **concord binary**: `36.00 MiB` (`main-0b9ec3d`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns
- **Upstream Mode**: `dual-end (honk↔honk vs sing-box↔sing-box; snell_v6→honk)`

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | TCP CPU% | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | UDP CPU% | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 86.3 | 41.48 | 41.7 | 118.733 | 0.1 | 186012.8 / 2.91 | 30341.5 | 57660.2 / 0.802 | 0.2 | 86975.5 (0.864) | 37.38 |
| `singbox_ebpf_socket_assign_direct` | 136.7 | 65.03 | 115.89 | 62.419 | 81.8 | 119990.4 / 2.94 | 8348.8 | 70484.4 / 1.013 | 147.8 | 36770.6 (1.072) | 104.59 |
| `singbox_tun_go_direct` | 205.7 | 62.58 | 86.45 | 59.908 | 81.1 | 110504.0 / 3.12 | 5908.0 | 69283.3 / 1.188 | 49.8 | 35283.3 (0.842) | 86.45 |
| `concord_tproxy_direct` | 28.9 | 17.74 | 27.88 | 58.356 | 77.2 | 120868.6 / 2.52 | 11746.0 | 56374.2 / 0.919 | 51.9 | 71225.6 (0.612) | 19.98 |
| `concord_tun_system_direct` | 24.5 | 18.95 | 47.94 | 48.396 | 158.0 | 118433.5 / 3.52 | 19911.2 | 57359.8 / 0.881 | 57.4 | 68419.1 (0.66) | 25.02 |
| `honk_vless_tls` | 87.7 | 51.39 | 56.36 | 27.231 | 138.2 | 85426.9 / 3.45 | - | - | - | - | - |
| `singbox_ebpf_vless_tls` | 137.3 | 66.89 | 106.65 | 17.758 | 123.5 | 77511.1 / 4.04 | - | - | - | - | - |
| `singbox_tun_go_vless_tls` | 120.1 | 62.61 | 102.75 | 17.306 | 123.7 | 73150.5 / 4.23 | - | - | - | - | - |
| `concord_tproxy_vless_tls` | 23.8 | 20.95 | 27.21 | 18.276 | 179.3 | 85701.5 / 3.3 | - | - | - | - | - |
| `concord_tun_system_vless_tls` | 24.3 | 22.61 | 60.0 | 13.214 | 193.7 | 79371.2 / 3.3 | - | - | - | - | - |
| `honk_vless_vision` | 86.9 | 51.23 | 54.31 | 24.444 | 152.6 | 82240.8 / 3.36 | - | - | - | - | - |
| `singbox_ebpf_vless_vision` | 148.0 | 66.0 | 113.95 | 17.733 | 136.2 | 77131.0 / 4.04 | - | - | - | - | - |
| `singbox_tun_go_vless_vision` | 119.7 | 62.43 | 101.21 | 17.335 | 135.8 | 72998.3 / 4.26 | - | - | - | - | - |
| `concord_tproxy_vless_vision` | 23.5 | 21.0 | 26.89 | 18.548 | 180.3 | 84826.7 / 3.22 | - | - | - | - | - |
| `concord_tun_system_vless_vision` | 23.8 | 22.3 | 60.08 | 13.569 | 193.6 | 77487.8 / 3.34 | - | - | - | - | - |
| `honk_ss_aead` | 83.2 | 43.04 | 46.18 | 29.732 | 139.1 | 82021.3 / 3.38 | - | - | - | - | - |
| `singbox_ebpf_ss_aead` | 133.7 | 64.56 | 87.86 | 17.724 | 124.0 | 77474.8 / 3.89 | - | - | - | - | - |
| `singbox_tun_go_ss_aead` | 132.1 | 62.58 | 79.48 | 17.662 | 121.3 | 73642.3 / 4.09 | - | - | - | - | - |
| `concord_tproxy_ss_aead` | 22.6 | 19.27 | 22.38 | 27.774 | 149.3 | 83803.7 / 3.37 | - | - | - | - | - |
| `concord_tun_system_ss_aead` | 23.1 | 20.68 | 58.29 | 18.066 | 183.6 | 77484.8 / 3.41 | - | - | - | - | - |
| `honk_ss_2022` | 99.1 | 48.32 | 49.49 | 29.111 | 138.0 | 81545.7 / 3.37 | - | - | - | - | - |
| `singbox_ebpf_ss_2022` | 148.8 | 65.51 | 89.91 | 19.493 | 124.3 | 76428.5 / 3.88 | - | - | - | - | - |
| `singbox_tun_go_ss_2022` | 146.5 | 62.46 | 80.83 | 18.909 | 126.0 | 73533.6 / 4.02 | - | - | - | - | - |
| `concord_tproxy_ss_2022` | 22.8 | 19.45 | 23.45 | 31.434 | 139.0 | 83973.1 / 3.37 | - | - | - | - | - |
| `concord_tun_system_ss_2022` | 23.0 | 20.64 | 58.31 | 18.534 | 183.0 | 78024.5 / 3.34 | - | - | - | - | - |
| `honk_snell_v6` | 84.3 | 50.63 | 52.25 | 16.659 | 173.8 | 56351.0 / 4.71 | - | - | - | - | - |
| `singbox_ebpf_snell_v6` | 133.4 | 65.92 | 86.84 | 15.498 | 177.9 | 57030.2 / 5.26 | - | - | - | - | - |
| `singbox_tun_go_snell_v6` | 119.6 | 62.49 | 78.36 | 15.332 | 177.9 | 54091.9 / 5.65 | - | - | - | - | - |
| `concord_tproxy_snell_v6` | 23.0 | 19.34 | 23.64 | 21.074 | 155.2 | 57950.8 / 4.71 | - | - | - | - | - |
| `concord_tun_system_snell_v6` | 23.4 | 20.61 | 58.23 | 14.123 | 180.7 | 54822.7 / 5.09 | - | - | - | - | - |
| `honk_hy2` | 90.1 | 44.41 | 63.05 | 6.545 | 117.3 | 76735.2 / 3.28 | - | - | - | - | - |
| `singbox_ebpf_hy2` | 149.2 | 68.44 | 112.49 | 3.535 | 125.7 | 68619.6 / 3.78 | - | - | - | - | - |
| `singbox_tun_go_hy2` | 123.4 | 65.0 | 102.48 | 3.59 | 129.1 | 66281.5 / 3.85 | - | - | - | - | - |
| `concord_tproxy_hy2` | 24.7 | 22.27 | 38.95 | 3.761 | 118.2 | 76112.9 / 3.21 | - | - | - | - | - |
| `concord_tun_system_hy2` | 24.5 | 22.94 | 73.97 | 3.408 | 126.5 | 67690.9 / 3.51 | - | - | - | - | - |

## Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go | `concord` TProxy | `concord` TUN sys |
|---|---:|---:|---:|---:|---:|
| **Direct** | 118.73G / 186.0k / 41.7M | 62.42G / 120.0k / 115.9M | 59.91G / 110.5k / 86.5M | 58.36G / 120.9k / 27.9M | 48.40G / 118.4k / 47.9M |
| **VLESS+TLS** | 27.23G / 85.4k / 56.4M | 17.76G / 77.5k / 106.7M | 17.31G / 73.2k / 102.8M | 18.28G / 85.7k / 27.2M | 13.21G / 79.4k / 60.0M |
| **VLESS+Vision** | 24.44G / 82.2k / 54.3M | 17.73G / 77.1k / 114.0M | 17.34G / 73.0k / 101.2M | 18.55G / 84.8k / 26.9M | 13.57G / 77.5k / 60.1M |
| **SS AEAD** | 29.73G / 82.0k / 46.2M | 17.72G / 77.5k / 87.9M | 17.66G / 73.6k / 79.5M | 27.77G / 83.8k / 22.4M | 18.07G / 77.5k / 58.3M |
| **SS-2022** | 29.11G / 81.5k / 49.5M | 19.49G / 76.4k / 89.9M | 18.91G / 73.5k / 80.8M | 31.43G / 84.0k / 23.4M | 18.53G / 78.0k / 58.3M |
| **Snell v6** | 16.66G / 56.4k / 52.2M | 15.50G / 57.0k / 86.8M | 15.33G / 54.1k / 78.4M | 21.07G / 58.0k / 23.6M | 14.12G / 54.8k / 58.2M |
| **Hysteria2** | 6.54G / 76.7k / 63.0M | 3.54G / 68.6k / 112.5M | 3.59G / 66.3k / 102.5M | 3.76G / 76.1k / 39.0M | 3.41G / 67.7k / 74.0M |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +90.2% (honk better) | +55.0% (honk better) | -64.0% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +98.2% (honk better) | +68.3% (honk better) | -51.8% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +53.3% (honk better) | +10.2% (honk better) | -47.2% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +57.4% (honk better) | +16.8% (honk better) | -45.1% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box eBPF) | +37.8% (honk better) | +6.6% (honk better) | -52.3% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box TUN Go stack) | +41.0% (honk better) | +12.7% (honk better) | -46.3% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +67.7% (honk better) | +5.9% (honk better) | -47.4% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +68.3% (honk better) | +11.4% (honk better) | -41.9% (honk better) |
| Shadowsocks 2022 (honk eBPF vs sing-box eBPF) | +49.3% (honk better) | +6.7% (honk better) | -45.0% (honk better) |
| Shadowsocks 2022 (honk eBPF vs sing-box TUN Go stack) | +54.0% (honk better) | +10.9% (honk better) | -38.8% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +7.5% (honk better) | -1.2% (sing-box better) | -39.8% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +8.7% (honk better) | +4.2% (honk better) | -33.3% (honk better) |
| Hysteria2 (honk eBPF vs sing-box eBPF) | +85.1% (honk better) | +11.8% (honk better) | -44.0% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | +82.3% (honk better) | +15.8% (honk better) | -38.5% (honk better) |
| Direct (honk eBPF vs concord TProxy) | +103.5% (honk better) | +53.9% (honk better) | +49.6% (concord better) |
| Direct (honk eBPF vs concord TUN system) | +145.3% (honk better) | +57.1% (honk better) | -13.0% (honk better) |
| VLESS+TLS (honk eBPF vs concord TProxy) | +49.0% (honk better) | -0.3% (concord better) | +107.1% (concord better) |
| VLESS+TLS (honk eBPF vs concord TUN system) | +106.1% (honk better) | +7.6% (honk better) | -6.1% (honk better) |
| VLESS+Vision (honk eBPF vs concord TProxy) | +31.8% (honk better) | -3.0% (concord better) | +102.0% (concord better) |
| VLESS+Vision (honk eBPF vs concord TUN system) | +80.1% (honk better) | +6.1% (honk better) | -9.6% (honk better) |
| Shadowsocks AEAD (honk eBPF vs concord TProxy) | +7.0% (honk better) | -2.1% (concord better) | +106.3% (concord better) |
| Shadowsocks AEAD (honk eBPF vs concord TUN system) | +64.6% (honk better) | +5.9% (honk better) | -20.8% (honk better) |
| Shadowsocks 2022 (honk eBPF vs concord TProxy) | -7.4% (concord better) | -2.9% (concord better) | +111.0% (concord better) |
| Shadowsocks 2022 (honk eBPF vs concord TUN system) | +57.1% (honk better) | +4.5% (honk better) | -15.1% (honk better) |
| Snell v6 (honk eBPF vs concord TProxy) | -20.9% (concord better) | -2.8% (concord better) | +121.0% (concord better) |
| Snell v6 (honk eBPF vs concord TUN system) | +18.0% (honk better) | +2.8% (honk better) | -10.3% (honk better) |
| Hysteria2 (honk eBPF vs concord TProxy) | +74.0% (honk better) | +0.8% (honk better) | +61.9% (concord better) |
| Hysteria2 (honk eBPF vs concord TUN system) | +92.0% (honk better) | +13.4% (honk better) | -14.8% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "concord tp direct", "concord tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "concord tp vless", "concord tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "concord tp vision", "concord tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "concord tp ss", "concord tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "concord tp ss2022", "concord tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "concord tp snell6", "concord tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "concord tp hy2", "concord tun hy2"]
  y-axis "Gbps" 0 --> 149
  bar [118.733, 62.419, 59.908, 58.356, 48.396, 27.231, 17.758, 17.306, 18.276, 13.214, 24.444, 17.733, 17.335, 18.548, 13.569, 29.732, 17.724, 17.662, 27.774, 18.066, 29.111, 19.493, 18.909, 31.434, 18.534, 16.659, 15.498, 15.332, 21.074, 14.123, 6.545, 3.535, 3.59, 3.761, 3.408]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "concord tp direct", "concord tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "concord tp vless", "concord tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "concord tp vision", "concord tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "concord tp ss", "concord tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "concord tp ss2022", "concord tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "concord tp snell6", "concord tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "concord tp hy2", "concord tun hy2"]
  y-axis "MiB" 0 --> 144
  bar [41.7, 115.89, 86.45, 27.88, 47.94, 56.36, 106.65, 102.75, 27.21, 60.0, 54.31, 113.95, 101.21, 26.89, 60.08, 46.18, 87.86, 79.48, 22.38, 58.29, 49.49, 89.91, 80.83, 23.45, 58.31, 52.25, 86.84, 78.36, 23.64, 58.23, 63.05, 112.49, 102.48, 38.95, 73.97]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "concord tp direct", "concord tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "concord tp vless", "concord tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "concord tp vision", "concord tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "concord tp ss", "concord tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "concord tp ss2022", "concord tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "concord tp snell6", "concord tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "concord tp hy2", "concord tun hy2"]
  y-axis "Req/sec" 0 --> 223215
  bar [186012.8, 119990.4, 110504.0, 120868.6, 118433.5, 85426.9, 77511.1, 73150.5, 85701.5, 79371.2, 82240.8, 77131.0, 72998.3, 84826.7, 77487.8, 82021.3, 77474.8, 73642.3, 83803.7, 77484.8, 81545.7, 76428.5, 73533.6, 83973.1, 78024.5, 56351.0, 57030.2, 54091.9, 57950.8, 54822.7, 76735.2, 68619.6, 66281.5, 76112.9, 67690.9]
```

## Kernel Drop Counters (delta per iperf run)

| Scenario | Test | Non-zero counters |
|---|---|---|
| `honk_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 1101 |
| `singbox_ebpf_socket_assign_direct` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 2359, `ns_proxy.Tcp.RetransSegs` 19 |
| `singbox_ebpf_socket_assign_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 16415, `ns_proxy.Tcp.RetransSegs` 5298 |
| `singbox_tun_go_direct` | `tcp_1stream` | `ns_proxy.Tcp.RetransSegs` 202 |
| `singbox_tun_go_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3309, `ns_proxy.Tcp.RetransSegs` 26012, `ns_upstream.TcpExt.PruneCalled` 3 |
| `concord_tproxy_direct` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 1480 |
| `concord_tproxy_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 1107, `ns_proxy.Tcp.RetransSegs` 9662 |
| `concord_tun_system_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2, `ns_proxy.Tcp.RetransSegs` 7 |
| `honk_vless_tls` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 1, `ns_proxy.Tcp.RetransSegs` 1 |
| `honk_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6809, `ns_proxy.Tcp.RetransSegs` 1618, `ns_upstream.Tcp.RetransSegs` 29 |
| `singbox_ebpf_vless_tls` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 280 |
| `singbox_ebpf_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6046, `ns_proxy.Tcp.RetransSegs` 1081, `ns_upstream.Tcp.RetransSegs` 5177, `ns_upstream.TcpExt.PruneCalled` 9 |
| `singbox_tun_go_vless_tls` | `tcp_1stream` | `ns_upstream.TcpExt.PruneCalled` 82 |
| `singbox_tun_go_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3424, `ns_proxy.Tcp.RetransSegs` 966, `ns_upstream.Tcp.RetransSegs` 4589, `ns_upstream.TcpExt.PruneCalled` 3 |
| `concord_tproxy_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4377, `ns_proxy.Tcp.RetransSegs` 174, `ns_upstream.Tcp.RetransSegs` 23 |
| `concord_tun_system_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6471, `ns_proxy.Tcp.RetransSegs` 78, `ns_upstream.Tcp.RetransSegs` 35 |
| `honk_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 33 |
| `honk_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7585, `ns_proxy.Tcp.RetransSegs` 550, `ns_upstream.Tcp.RetransSegs` 46 |
| `singbox_ebpf_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 323 |
| `singbox_ebpf_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7477, `ns_proxy.Tcp.RetransSegs` 2158, `ns_upstream.Tcp.RetransSegs` 6282 |
| `singbox_tun_go_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 396 |
| `singbox_tun_go_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2455, `ns_proxy.Tcp.RetransSegs` 2052, `ns_upstream.Tcp.RetransSegs` 5470, `ns_upstream.TcpExt.PruneCalled` 9 |
| `concord_tproxy_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3504, `ns_proxy.Tcp.RetransSegs` 174, `ns_upstream.Tcp.RetransSegs` 74 |
| `concord_tun_system_vless_vision` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 400 |
| `concord_tun_system_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3737, `ns_proxy.Tcp.RetransSegs` 79, `ns_upstream.Tcp.RetransSegs` 38 |
| `honk_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 1 |
| `honk_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6852, `ns_proxy.Tcp.RetransSegs` 1223, `ns_upstream.Tcp.RetransSegs` 31 |
| `singbox_ebpf_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 218 |
| `singbox_ebpf_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3467, `ns_proxy.Tcp.RetransSegs` 1649, `ns_upstream.Tcp.RetransSegs` 7046 |
| `singbox_tun_go_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 291 |
| `singbox_tun_go_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2005, `ns_proxy.Tcp.RetransSegs` 1432, `ns_upstream.Tcp.RetransSegs` 4413, `ns_upstream.TcpExt.PruneCalled` 13 |
| `concord_tproxy_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 20 |
| `concord_tproxy_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4508, `ns_proxy.Tcp.RetransSegs` 734, `ns_upstream.Tcp.RetransSegs` 31 |
| `concord_tun_system_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 58 |
| `concord_tun_system_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 9166, `ns_proxy.Tcp.RetransSegs` 59, `ns_upstream.Tcp.RetransSegs` 39 |
| `honk_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6540, `ns_proxy.Tcp.RetransSegs` 1288, `ns_upstream.Tcp.RetransSegs` 21 |
| `singbox_ebpf_ss_2022` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 216 |
| `singbox_ebpf_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6179, `ns_proxy.Tcp.RetransSegs` 2334, `ns_upstream.Tcp.RetransSegs` 4549, `ns_upstream.TcpExt.PruneCalled` 2 |
| `singbox_tun_go_ss_2022` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 100 |
| `singbox_tun_go_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3482, `ns_proxy.Tcp.RetransSegs` 1680, `ns_upstream.Tcp.RetransSegs` 3375, `ns_upstream.TcpExt.PruneCalled` 1 |
| `concord_tproxy_ss_2022` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 16 |
| `concord_tproxy_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6232, `ns_proxy.Tcp.RetransSegs` 1162, `ns_upstream.Tcp.RetransSegs` 44 |
| `concord_tun_system_ss_2022` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 8 |
| `concord_tun_system_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4092, `ns_proxy.Tcp.RetransSegs` 106, `ns_upstream.Tcp.RetransSegs` 43 |
| `honk_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6906, `ns_proxy.Tcp.RetransSegs` 240, `ns_upstream.Tcp.RetransSegs` 31 |
| `singbox_ebpf_snell_v6` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 15 |
| `singbox_ebpf_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6264, `ns_proxy.Tcp.RetransSegs` 309, `ns_upstream.Tcp.RetransSegs` 30 |
| `singbox_tun_go_snell_v6` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 90, `ns_upstream.Tcp.RetransSegs` 11 |
| `singbox_tun_go_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4013, `ns_proxy.Tcp.RetransSegs` 271, `ns_upstream.Tcp.RetransSegs` 33 |
| `concord_tproxy_snell_v6` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 30, `ns_upstream.Tcp.RetransSegs` 13 |
| `concord_tproxy_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5526, `ns_proxy.Tcp.RetransSegs` 707, `ns_upstream.Tcp.RetransSegs` 21 |
| `concord_tun_system_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4458, `ns_proxy.Tcp.RetransSegs` 133, `ns_upstream.Tcp.RetransSegs` 34 |
| `honk_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 354, `ns_upstream.Tcp.RetransSegs` 5 |
| `honk_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5617 |
| `singbox_ebpf_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 10 |
| `singbox_tun_go_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 13 |
| `concord_tproxy_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 456, `ns_upstream.Tcp.RetransSegs` 5 |
| `concord_tproxy_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 1935 |
| `concord_tun_system_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 158, `ns_upstream.Tcp.RetransSegs` 7 |
| `concord_tun_system_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 208 |
