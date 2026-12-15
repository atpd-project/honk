# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `37.10 MiB` | **sing-box binary**: `84.78 MiB` (`sing-box version testing-ebpf-56352b9`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns
- **Upstream Mode**: `dual-end (honk↔honk vs sing-box↔sing-box) + shoes`

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | TCP 8s DL (Gbps) | TCP CPU% | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | UDP CPU% | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 76.4 | 48.3 | 52.2 | 131.099 | 132.208 | 0.1 | 192014.1 / 2.75 | 25449.0 | 58382.8 / 0.807 | 0.1 | 95139.4 (0.804) | 41.45 |
| `singbox_ebpf_socket_assign_direct` | 145.6 | 65.71 | 113.02 | 80.379 | 81.734 | 83.2 | 122957.3 / 2.8 | 7785.3 | 72648.2 / 0.949 | 145.7 | 37800.6 (1.05) | 107.27 |
| `singbox_tun_go_direct` | 200.1 | 61.93 | 88.38 | 78.431 | 78.988 | 92.2 | 114863.8 / 3.03 | 5951.5 | 70492.6 / 1.158 | 48.7 | 36734.4 (0.776) | 88.38 |
| `honk_vless_tls` | 91.4 | 49.17 | 56.88 | 29.835 | 26.687 | 142.9 | 89269.6 / 3.32 | 3758.8 | - | - | - | - |
| `honk_shoes_vless_tls` | 108.7 | 55.42 | 59.15 | 23.126 | 27.397 | 114.7 | 85664.6 / 3.68 | 4056.4 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 147.7 | 66.47 | 110.7 | 18.702 | 17.945 | 143.4 | 78918.3 / 3.96 | 2113.4 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 120.6 | 63.08 | 102.21 | 18.59 | 17.461 | 144.8 | 75271.7 / 4.48 | 2025.0 | - | - | - | - |
| `honk_vless_vision` | 95.4 | 48.48 | 67.81 | 25.217 | 23.768 | 167.2 | 84844.1 / 3.32 | 3514.6 | - | - | - | - |
| `honk_shoes_vless_vision` | 88.3 | 55.77 | 70.66 | 21.453 | 22.351 | 140.4 | 82925.7 / 3.47 | 3918.7 | - | - | - | - |
| `singbox_ebpf_vless_vision` | 147.2 | 66.48 | 113.71 | 18.175 | 17.482 | 148.1 | 78565.7 / 3.95 | 3173.0 | - | - | - | - |
| `singbox_tun_go_vless_vision` | 132.9 | 63.38 | 98.82 | 17.303 | 16.547 | 150.9 | 74286.3 / 4.09 | 2949.7 | - | - | - | - |
| `honk_ss_aead` | 77.4 | 47.15 | 55.13 | 30.442 | 23.321 | 167.9 | 85901.9 / 3.28 | 8364.2 | - | - | - | - |
| `honk_shoes_ss_aead` | 84.8 | 50.89 | 59.3 | 25.896 | 20.744 | 140.4 | 86886.8 / 3.27 | 5409.5 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 148.2 | 64.87 | 87.43 | 18.206 | 17.418 | 148.3 | 78811.9 / 3.78 | 10569.6 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 147.5 | 61.74 | 79.19 | 17.882 | 16.748 | 146.8 | 75191.3 / 3.97 | 7984.0 | - | - | - | - |
| `honk_ss_2022` | 77.1 | 52.0 | 60.34 | 31.185 | 22.309 | 174.8 | 85249.8 / 3.23 | 13608.1 | - | - | - | - |
| `singbox_ebpf_ss_2022` | 134.0 | 65.28 | 90.74 | 20.191 | 22.697 | 138.3 | 78552.8 / 3.8 | 8885.7 | - | - | - | - |
| `singbox_tun_go_ss_2022` | 146.4 | 62.4 | 80.66 | 20.27 | 22.535 | 140.9 | 74689.0 / 4.05 | 7573.6 | - | - | - | - |
| `honk_snell_v6` | 82.0 | 47.38 | 59.47 | 22.289 | 15.837 | 165.1 | 64972.4 / 4.12 | 6113.1 | - | - | - | - |
| `honk_shoes_snell_v6` | 83.2 | 60.54 | 60.67 | 21.801 | 13.379 | 155.2 | 61554.1 / 4.26 | 2335.2 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 147.7 | 65.4 | 88.16 | 15.673 | 15.584 | 186.0 | 60121.7 / 5.19 | 4591.2 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 147.9 | 62.54 | 77.65 | 15.313 | 14.76 | 185.9 | 57281.4 / 5.32 | 3729.3 | - | - | - | - |
| `honk_hy2` | 90.7 | 47.99 | 65.58 | 6.165 | 6.4 | 134.9 | 78434.1 / 3.23 | 16365.9 | - | - | - | - |
| `honk_shoes_hy2` | 86.2 | 55.64 | 58.15 | 6.018 | 5.606 | 125.3 | 80180.4 / 3.19 | 15606.1 | - | - | - | - |
| `singbox_ebpf_hy2` | 147.9 | 68.29 | 109.88 | 3.631 | 3.672 | 142.9 | 68368.7 / 3.91 | 13631.0 | - | - | - | - |
| `singbox_tun_go_hy2` | 120.9 | 64.78 | 100.09 | 3.539 | 3.623 | 142.0 | 66629.4 / 3.99 | 9851.1 | - | - | - | - |

## Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go |
|---|---:|---:|---:|
| **Direct** | 131.10G / 192.0k / 52.2M | 80.38G / 123.0k / 113.0M | 78.43G / 114.9k / 88.4M |
| **VLESS+TLS** | 29.84G / 89.3k / 56.9M | 18.70G / 78.9k / 110.7M | 18.59G / 75.3k / 102.2M |
| **VLESS+Vision** | 25.22G / 84.8k / 67.8M | 18.18G / 78.6k / 113.7M | 17.30G / 74.3k / 98.8M |
| **SS AEAD** | 30.44G / 85.9k / 55.1M | 18.21G / 78.8k / 87.4M | 17.88G / 75.2k / 79.2M |
| **SS-2022** | 31.18G / 85.2k / 60.3M | 20.19G / 78.6k / 90.7M | 20.27G / 74.7k / 80.7M |
| **Snell v6** | 22.29G / 65.0k / 59.5M | 15.67G / 60.1k / 88.2M | 15.31G / 57.3k / 77.7M |
| **Hysteria2** | 6.17G / 78.4k / 65.6M | 3.63G / 68.4k / 109.9M | 3.54G / 66.6k / 100.1M |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +63.1% (honk better) | +56.2% (honk better) | -53.8% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +67.2% (honk better) | +67.2% (honk better) | -40.9% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +59.5% (honk better) | +13.1% (honk better) | -48.6% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +60.5% (honk better) | +18.6% (honk better) | -44.3% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box eBPF) | +38.7% (honk better) | +8.0% (honk better) | -40.4% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box TUN Go stack) | +45.7% (honk better) | +14.2% (honk better) | -31.4% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +67.2% (honk better) | +9.0% (honk better) | -36.9% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +70.2% (honk better) | +14.2% (honk better) | -30.4% (honk better) |
| Shadowsocks 2022 (honk eBPF vs sing-box eBPF) | +54.5% (honk better) | +8.5% (honk better) | -33.5% (honk better) |
| Shadowsocks 2022 (honk eBPF vs sing-box TUN Go stack) | +53.8% (honk better) | +14.1% (honk better) | -25.2% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +42.2% (honk better) | +8.1% (honk better) | -32.5% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +45.6% (honk better) | +13.4% (honk better) | -23.4% (honk better) |
| Hysteria2 (honk eBPF vs sing-box eBPF) | +69.8% (honk better) | +14.7% (honk better) | -40.3% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | +74.2% (honk better) | +17.7% (honk better) | -34.5% (honk better) |

## Server 1v1 Comparison (`honk` server vs `shoes`, `honk` eBPF client)

| Protocol | `honk` Up (Gbps) | `shoes` Up (Gbps) | Up Δ | `honk` Down (Gbps) | `shoes` Down (Gbps) | Down Δ | `honk` KA (RPS) | `shoes` KA (RPS) | KA Δ | `honk` CPS (RPS) | `shoes` CPS (RPS) | CPS Δ |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **VLESS+TLS** | 29.835 | 23.126 | +29.0% | 26.687 | 27.397 | -2.6% | 89269.6 | 85664.6 | +4.2% | 3758.8 | 4056.4 | -7.3% |
| **VLESS+Vision** | 25.217 | 21.453 | +17.5% | 23.768 | 22.351 | +6.3% | 84844.1 | 82925.7 | +2.3% | 3514.6 | 3918.7 | -10.3% |
| **SS AEAD** | 30.442 | 25.896 | +17.6% | 23.321 | 20.744 | +12.4% | 85901.9 | 86886.8 | -1.1% | 8364.2 | 5409.5 | +54.6% |
| **Snell v6** | 22.289 | 21.801 | +2.2% | 15.837 | 13.379 | +18.4% | 64972.4 | 61554.1 | +5.6% | 6113.1 | 2335.2 | +161.8% |
| **Hysteria2** | 6.165 | 6.018 | +2.4% | 6.400 | 5.606 | +14.2% | 78434.1 | 80180.4 | -2.2% | 16365.9 | 15606.1 | +4.9% |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "honk vless", "shoes vless", "sb ebpf vless", "sb tun vless", "honk vision", "shoes vision", "sb ebpf vision", "sb tun vision", "honk ss", "shoes ss", "sb ebpf ss", "sb tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "honk snell6", "shoes snell6", "sb ebpf snell6", "sb tun snell6", "honk hy2", "shoes hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "Gbps" 0 --> 164
  bar [131.099, 80.379, 78.431, 29.835, 23.126, 18.702, 18.59, 25.217, 21.453, 18.175, 17.303, 30.442, 25.896, 18.206, 17.882, 31.185, 20.191, 20.27, 22.289, 21.801, 15.673, 15.313, 6.165, 6.018, 3.631, 3.539]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "honk vless", "shoes vless", "sb ebpf vless", "sb tun vless", "honk vision", "shoes vision", "sb ebpf vision", "sb tun vision", "honk ss", "shoes ss", "sb ebpf ss", "sb tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "honk snell6", "shoes snell6", "sb ebpf snell6", "sb tun snell6", "honk hy2", "shoes hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "MiB" 0 --> 142
  bar [52.2, 113.02, 88.38, 56.88, 59.15, 110.7, 102.21, 67.81, 70.66, 113.71, 98.82, 55.13, 59.3, 87.43, 79.19, 60.34, 90.74, 80.66, 59.47, 60.67, 88.16, 77.65, 65.58, 58.15, 109.88, 100.09]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "honk vless", "shoes vless", "sb ebpf vless", "sb tun vless", "honk vision", "shoes vision", "sb ebpf vision", "sb tun vision", "honk ss", "shoes ss", "sb ebpf ss", "sb tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "honk snell6", "shoes snell6", "sb ebpf snell6", "sb tun snell6", "honk hy2", "shoes hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "Req/sec" 0 --> 230416
  bar [192014.1, 122957.3, 114863.8, 89269.6, 85664.6, 78918.3, 75271.7, 84844.1, 82925.7, 78565.7, 74286.3, 85901.9, 86886.8, 78811.9, 75191.3, 85249.8, 78552.8, 74689.0, 64972.4, 61554.1, 60121.7, 57281.4, 78434.1, 80180.4, 68368.7, 66629.4]
```

## Kernel Drop Counters (delta per iperf run)

| Scenario | Test | Non-zero counters |
|---|---|---|
| `honk_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 18146 |
| `honk_direct` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 14632 |
| `singbox_ebpf_socket_assign_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 36497, `ns_proxy.Tcp.RetransSegs` 8572 |
| `singbox_ebpf_socket_assign_direct` | `tcp_8stream_dl` | `ns_client.TcpExt.PruneCalled` 2, `ns_upstream.Tcp.RetransSegs` 2545 |
| `singbox_tun_go_direct` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 259 |
| `singbox_tun_go_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 44219, `ns_proxy.Tcp.RetransSegs` 8337 |
| `singbox_tun_go_direct` | `tcp_8stream_dl` | `ns_client.TcpExt.PruneCalled` 2, `ns_proxy.Tcp.RetransSegs` 21007, `ns_upstream.Tcp.RetransSegs` 82009 |
| `honk_vless_tls` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 128, `ns_upstream.TcpExt.PruneCalled` 1 |
| `honk_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7097, `ns_proxy.Tcp.RetransSegs` 1649, `ns_upstream.Tcp.RetransSegs` 45 |
| `honk_vless_tls` | `tcp_8stream_dl` | `ns_client.Tcp.RetransSegs` 35, `ns_upstream.Tcp.RetransSegs` 29295 |
| `honk_shoes_vless_tls` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 5, `ns_upstream.Tcp.RetransSegs` 24 |
| `honk_shoes_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 8930, `ns_proxy.Tcp.RetransSegs` 940, `ns_upstream.Tcp.RetransSegs` 32 |
| `honk_shoes_vless_tls` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 40160 |
| `singbox_ebpf_vless_tls` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 477 |
| `singbox_ebpf_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7243, `ns_proxy.Tcp.RetransSegs` 1103, `ns_upstream.Tcp.RetransSegs` 4506, `ns_upstream.TcpExt.PruneCalled` 4 |
| `singbox_ebpf_vless_tls` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 4333 |
| `singbox_tun_go_vless_tls` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 81, `ns_upstream.Tcp.RetransSegs` 424 |
| `singbox_tun_go_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3450, `ns_proxy.Tcp.RetransSegs` 1128, `ns_upstream.Tcp.RetransSegs` 7499, `ns_upstream.TcpExt.PruneCalled` 1 |
| `singbox_tun_go_vless_tls` | `tcp_8stream_dl` | `ns_proxy.Tcp.RetransSegs` 320, `ns_upstream.Tcp.RetransSegs` 4121 |
| `honk_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 67 |
| `honk_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7280, `ns_proxy.Tcp.RetransSegs` 435, `ns_upstream.Tcp.RetransSegs` 336 |
| `honk_vless_vision` | `tcp_8stream_dl` | `ns_client.Tcp.RetransSegs` 14, `ns_upstream.Tcp.RetransSegs` 15310 |
| `honk_shoes_vless_vision` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 2, `ns_upstream.Tcp.RetransSegs` 14 |
| `honk_shoes_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7631, `ns_proxy.Tcp.RetransSegs` 988, `ns_upstream.Tcp.RetransSegs` 20 |
| `honk_shoes_vless_vision` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 17899 |
| `singbox_ebpf_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 378 |
| `singbox_ebpf_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7718, `ns_proxy.Tcp.RetransSegs` 1184, `ns_upstream.Tcp.RetransSegs` 6148 |
| `singbox_ebpf_vless_vision` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 3821 |
| `singbox_tun_go_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 272 |
| `singbox_tun_go_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2527, `ns_proxy.Tcp.RetransSegs` 1447, `ns_upstream.Tcp.RetransSegs` 4516, `ns_upstream.TcpExt.PruneCalled` 6 |
| `singbox_tun_go_vless_vision` | `tcp_8stream_dl` | `ns_proxy.Tcp.RetransSegs` 232, `ns_upstream.Tcp.RetransSegs` 5004 |
| `honk_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 53 |
| `honk_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6439, `ns_proxy.Tcp.RetransSegs` 1413, `ns_upstream.Tcp.RetransSegs` 41 |
| `honk_ss_aead` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 15813 |
| `honk_shoes_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 9022, `ns_proxy.Tcp.RetransSegs` 1353, `ns_upstream.Tcp.RetransSegs` 254 |
| `honk_shoes_ss_aead` | `tcp_8stream_dl` | `ns_client.Tcp.RetransSegs` 28, `ns_upstream.Tcp.RetransSegs` 4386 |
| `singbox_ebpf_ss_aead` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 3616, `ns_upstream.Tcp.RetransSegs` 170 |
| `singbox_ebpf_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3457, `ns_proxy.Tcp.RetransSegs` 1632, `ns_upstream.Tcp.RetransSegs` 6740 |
| `singbox_ebpf_ss_aead` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 3468 |
| `singbox_tun_go_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 315 |
| `singbox_tun_go_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 1849, `ns_proxy.Tcp.RetransSegs` 1306, `ns_upstream.Tcp.RetransSegs` 7415, `ns_upstream.TcpExt.PruneCalled` 3 |
| `singbox_tun_go_ss_aead` | `tcp_8stream_dl` | `ns_proxy.Tcp.RetransSegs` 268, `ns_upstream.Tcp.RetransSegs` 3857 |
| `honk_ss_2022` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 5 |
| `honk_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6823, `ns_proxy.Tcp.RetransSegs` 1322, `ns_upstream.Tcp.RetransSegs` 35 |
| `honk_ss_2022` | `tcp_8stream_dl` | `ns_client.Tcp.RetransSegs` 35, `ns_upstream.Tcp.RetransSegs` 9878 |
| `singbox_ebpf_ss_2022` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 5, `ns_upstream.Tcp.RetransSegs` 124 |
| `singbox_ebpf_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7541, `ns_proxy.Tcp.RetransSegs` 2088, `ns_upstream.Tcp.RetransSegs` 3403, `ns_upstream.TcpExt.PruneCalled` 6 |
| `singbox_ebpf_ss_2022` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 8670 |
| `singbox_tun_go_ss_2022` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 206 |
| `singbox_tun_go_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3484, `ns_proxy.Tcp.RetransSegs` 1956, `ns_upstream.Tcp.RetransSegs` 3733, `ns_upstream.TcpExt.PruneCalled` 3 |
| `singbox_tun_go_ss_2022` | `tcp_8stream_dl` | `ns_proxy.Tcp.RetransSegs` 688, `ns_upstream.Tcp.RetransSegs` 25523 |
| `honk_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4705, `ns_proxy.Tcp.RetransSegs` 1526, `ns_upstream.Tcp.RetransSegs` 16 |
| `honk_snell_v6` | `tcp_8stream_dl` | `ns_client.Tcp.RetransSegs` 21, `ns_upstream.Tcp.RetransSegs` 8254 |
| `honk_shoes_snell_v6` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 3, `ns_upstream.Tcp.RetransSegs` 26 |
| `honk_shoes_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5961, `ns_proxy.Tcp.RetransSegs` 939, `ns_upstream.Tcp.RetransSegs` 65 |
| `honk_shoes_snell_v6` | `tcp_8stream_dl` | `ns_client.Tcp.RetransSegs` 28, `ns_proxy.TcpExt.PruneCalled` 4, `ns_upstream.Tcp.RetransSegs` 5059 |
| `singbox_ebpf_snell_v6` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 4 |
| `singbox_ebpf_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5899, `ns_proxy.Tcp.RetransSegs` 335, `ns_upstream.Tcp.RetransSegs` 35 |
| `singbox_ebpf_snell_v6` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 6358 |
| `singbox_tun_go_snell_v6` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 2 |
| `singbox_tun_go_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3030, `ns_proxy.Tcp.RetransSegs` 293, `ns_upstream.Tcp.RetransSegs` 28 |
| `singbox_tun_go_snell_v6` | `tcp_8stream_dl` | `ns_proxy.Tcp.RetransSegs` 190, `ns_upstream.Tcp.RetransSegs` 8498 |
| `honk_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 155 |
| `honk_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5516 |
| `honk_hy2` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 2809 |
| `honk_shoes_hy2` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 9 |
| `honk_shoes_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 31 |
| `honk_shoes_hy2` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 1313 |
| `singbox_ebpf_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 1 |
| `singbox_ebpf_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 14 |
| `singbox_ebpf_hy2` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 26 |
| `singbox_tun_go_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 12 |
| `singbox_tun_go_hy2` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 32 |
