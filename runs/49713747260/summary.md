# honk vs sing-box vs concord Benchmark Comparison

- **honk-core binary**: `26.67 MiB` | **sing-box binary**: `87.36 MiB` (`sing-box version testing-ebpf-feea104`) | **concord binary**: `36.00 MiB` (`main-0b9ec3d`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns
- **Upstream Mode**: `dual-end (honk↔honk vs sing-box↔sing-box; snell_v6→honk)`

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | TCP CPU% | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | UDP CPU% | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 89.9 | 43.4 | 43.44 | 130.061 | 0.2 | 184575.1 / 2.94 | 30630.7 | 56796.9 / 0.824 | 0.2 | 90582.0 (0.809) | 35.62 |
| `singbox_ebpf_socket_assign_direct` | 151.6 | 64.51 | 115.8 | 61.902 | 80.9 | 117911.6 / 2.93 | 7954.8 | 69654.1 / 1.065 | 148.2 | 36262.9 (1.084) | 108.27 |
| `singbox_tun_go_direct` | 194.2 | 61.93 | 84.82 | 60.212 | 83.3 | 110216.6 / 3.11 | 6267.5 | 69003.2 / 1.223 | 49.5 | 35517.5 (0.789) | 84.82 |
| `concord_tproxy_direct` | 25.3 | 17.52 | 27.1 | 63.076 | 76.7 | 123435.0 / 2.47 | 11694.9 | 53906.8 / 0.914 | 51.5 | 68641.3 (0.612) | 19.2 |
| `concord_tun_system_direct` | 22.8 | 18.77 | 47.95 | 54.671 | 159.6 | 121187.8 / 3.57 | 20219.3 | 54696.5 / 0.898 | 56.1 | 68091.8 (0.674) | 24.61 |
| `honk_vless_tls` | 83.8 | 56.13 | 58.55 | 28.163 | 136.7 | 85126.2 / 3.41 | - | - | - | - | - |
| `singbox_ebpf_vless_tls` | 148.9 | 66.19 | 104.89 | 17.943 | 122.6 | 77545.4 / 4.04 | - | - | - | - | - |
| `singbox_tun_go_vless_tls` | 106.3 | 62.7 | 101.03 | 17.725 | 123.5 | 73833.9 / 4.2 | - | - | - | - | - |
| `concord_tproxy_vless_tls` | 23.5 | 21.15 | 27.52 | 17.88 | 180.4 | 86308.3 / 3.26 | - | - | - | - | - |
| `concord_tun_system_vless_tls` | 23.9 | 22.37 | 60.09 | 13.459 | 194.8 | 79945.0 / 3.25 | - | - | - | - | - |
| `honk_vless_vision` | 87.8 | 48.24 | 57.87 | 25.21 | 152.0 | 83207.5 / 3.36 | - | - | - | - | - |
| `singbox_ebpf_vless_vision` | 147.3 | 66.79 | 109.34 | 17.749 | 133.7 | 77002.9 / 4.0 | - | - | - | - | - |
| `singbox_tun_go_vless_vision` | 146.6 | 62.2 | 99.91 | 17.379 | 136.6 | 72666.9 / 4.26 | - | - | - | - | - |
| `concord_tproxy_vless_vision` | 24.4 | 20.94 | 26.38 | 17.981 | 180.8 | 84539.2 / 3.21 | - | - | - | - | - |
| `concord_tun_system_vless_vision` | 24.5 | 22.41 | 60.07 | 13.706 | 195.0 | 78291.7 / 3.34 | - | - | - | - | - |
| `honk_ss_aead` | 85.2 | 40.7 | 45.06 | 30.098 | 138.1 | 82460.9 / 3.3 | - | - | - | - | - |
| `singbox_ebpf_ss_aead` | 147.2 | 65.12 | 88.91 | 17.825 | 125.8 | 77789.4 / 3.86 | - | - | - | - | - |
| `singbox_tun_go_ss_aead` | 133.9 | 62.18 | 80.11 | 17.115 | 122.0 | 73982.8 / 4.1 | - | - | - | - | - |
| `concord_tproxy_ss_aead` | 22.8 | 19.27 | 22.31 | 27.673 | 149.8 | 84115.2 / 3.31 | - | - | - | - | - |
| `concord_tun_system_ss_aead` | 23.7 | 20.63 | 58.05 | 18.082 | 182.0 | 77686.6 / 3.37 | - | - | - | - | - |
| `honk_ss_2022` | 78.5 | 45.72 | 46.36 | 29.609 | 138.4 | 82681.1 / 3.36 | - | - | - | - | - |
| `singbox_ebpf_ss_2022` | 148.3 | 66.27 | 90.16 | 19.514 | 124.8 | 76276.5 / 3.92 | - | - | - | - | - |
| `singbox_tun_go_ss_2022` | 146.4 | 62.81 | 82.5 | 19.123 | 125.8 | 73166.8 / 4.07 | - | - | - | - | - |
| `concord_tproxy_ss_2022` | 22.7 | 19.5 | 23.6 | 31.55 | 138.7 | 85011.1 / 3.36 | - | - | - | - | - |
| `concord_tun_system_ss_2022` | 23.1 | 20.68 | 58.31 | 18.505 | 183.7 | 78595.6 / 3.33 | - | - | - | - | - |
| `honk_snell_v6` | 84.3 | 47.06 | 50.7 | 21.206 | 147.4 | 62621.6 / 4.25 | - | - | - | - | - |
| `singbox_ebpf_snell_v6` | 148.8 | 66.61 | 87.32 | 15.477 | 178.2 | 59316.7 / 5.18 | - | - | - | - | - |
| `singbox_tun_go_snell_v6` | 133.4 | 62.13 | 77.06 | 14.945 | 177.0 | 56567.0 / 5.42 | - | - | - | - | - |
| `concord_tproxy_snell_v6` | 23.2 | 19.37 | 23.73 | 21.307 | 155.3 | 60742.7 / 4.53 | - | - | - | - | - |
| `concord_tun_system_snell_v6` | 22.7 | 20.83 | 58.19 | 14.194 | 181.2 | 57277.8 / 4.76 | - | - | - | - | - |
| `honk_hy2` | 98.6 | 41.71 | 62.16 | 6.491 | 117.9 | 77259.4 / 3.2 | - | - | - | - | - |
| `singbox_ebpf_hy2` | 148.8 | 68.61 | 115.01 | 3.612 | 127.3 | 69013.6 / 3.74 | - | - | - | - | - |
| `singbox_tun_go_hy2` | 134.1 | 65.26 | 101.83 | 3.591 | 128.3 | 65930.0 / 3.9 | - | - | - | - | - |
| `concord_tproxy_hy2` | 24.6 | 22.12 | 39.03 | 3.675 | 119.8 | 76479.6 / 3.16 | - | - | - | - | - |
| `concord_tun_system_hy2` | 24.6 | 22.77 | 73.72 | 3.334 | 127.6 | 67787.8 / 3.46 | - | - | - | - | - |

## Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go | `concord` TProxy | `concord` TUN sys |
|---|---:|---:|---:|---:|---:|
| **Direct** | 130.06G / 184.6k / 43.4M | 61.90G / 117.9k / 115.8M | 60.21G / 110.2k / 84.8M | 63.08G / 123.4k / 27.1M | 54.67G / 121.2k / 48.0M |
| **VLESS+TLS** | 28.16G / 85.1k / 58.5M | 17.94G / 77.5k / 104.9M | 17.73G / 73.8k / 101.0M | 17.88G / 86.3k / 27.5M | 13.46G / 79.9k / 60.1M |
| **VLESS+Vision** | 25.21G / 83.2k / 57.9M | 17.75G / 77.0k / 109.3M | 17.38G / 72.7k / 99.9M | 17.98G / 84.5k / 26.4M | 13.71G / 78.3k / 60.1M |
| **SS AEAD** | 30.10G / 82.5k / 45.1M | 17.82G / 77.8k / 88.9M | 17.11G / 74.0k / 80.1M | 27.67G / 84.1k / 22.3M | 18.08G / 77.7k / 58.0M |
| **SS-2022** | 29.61G / 82.7k / 46.4M | 19.51G / 76.3k / 90.2M | 19.12G / 73.2k / 82.5M | 31.55G / 85.0k / 23.6M | 18.50G / 78.6k / 58.3M |
| **Snell v6** | 21.21G / 62.6k / 50.7M | 15.48G / 59.3k / 87.3M | 14.95G / 56.6k / 77.1M | 21.31G / 60.7k / 23.7M | 14.19G / 57.3k / 58.2M |
| **Hysteria2** | 6.49G / 77.3k / 62.2M | 3.61G / 69.0k / 115.0M | 3.59G / 65.9k / 101.8M | 3.67G / 76.5k / 39.0M | 3.33G / 67.8k / 73.7M |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +110.1% (honk better) | +56.5% (honk better) | -62.5% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +116.0% (honk better) | +67.5% (honk better) | -48.8% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +57.0% (honk better) | +9.8% (honk better) | -44.2% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +58.9% (honk better) | +15.3% (honk better) | -42.0% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box eBPF) | +42.0% (honk better) | +8.1% (honk better) | -47.1% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box TUN Go stack) | +45.1% (honk better) | +14.5% (honk better) | -42.1% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +68.9% (honk better) | +6.0% (honk better) | -49.3% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +75.9% (honk better) | +11.5% (honk better) | -43.8% (honk better) |
| Shadowsocks 2022 (honk eBPF vs sing-box eBPF) | +51.7% (honk better) | +8.4% (honk better) | -48.6% (honk better) |
| Shadowsocks 2022 (honk eBPF vs sing-box TUN Go stack) | +54.8% (honk better) | +13.0% (honk better) | -43.8% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +37.0% (honk better) | +5.6% (honk better) | -41.9% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +41.9% (honk better) | +10.7% (honk better) | -34.2% (honk better) |
| Hysteria2 (honk eBPF vs sing-box eBPF) | +79.7% (honk better) | +11.9% (honk better) | -46.0% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | +80.8% (honk better) | +17.2% (honk better) | -39.0% (honk better) |
| Direct (honk eBPF vs concord TProxy) | +106.2% (honk better) | +49.5% (honk better) | +60.3% (concord better) |
| Direct (honk eBPF vs concord TUN system) | +137.9% (honk better) | +52.3% (honk better) | -9.4% (honk better) |
| VLESS+TLS (honk eBPF vs concord TProxy) | +57.5% (honk better) | -1.4% (concord better) | +112.8% (concord better) |
| VLESS+TLS (honk eBPF vs concord TUN system) | +109.3% (honk better) | +6.5% (honk better) | -2.6% (honk better) |
| VLESS+Vision (honk eBPF vs concord TProxy) | +40.2% (honk better) | -1.6% (concord better) | +119.4% (concord better) |
| VLESS+Vision (honk eBPF vs concord TUN system) | +83.9% (honk better) | +6.3% (honk better) | -3.7% (honk better) |
| Shadowsocks AEAD (honk eBPF vs concord TProxy) | +8.8% (honk better) | -2.0% (concord better) | +102.0% (concord better) |
| Shadowsocks AEAD (honk eBPF vs concord TUN system) | +66.5% (honk better) | +6.1% (honk better) | -22.4% (honk better) |
| Shadowsocks 2022 (honk eBPF vs concord TProxy) | -6.2% (concord better) | -2.7% (concord better) | +96.4% (concord better) |
| Shadowsocks 2022 (honk eBPF vs concord TUN system) | +60.0% (honk better) | +5.2% (honk better) | -20.5% (honk better) |
| Snell v6 (honk eBPF vs concord TProxy) | -0.5% (concord better) | +3.1% (honk better) | +113.7% (concord better) |
| Snell v6 (honk eBPF vs concord TUN system) | +49.4% (honk better) | +9.3% (honk better) | -12.9% (honk better) |
| Hysteria2 (honk eBPF vs concord TProxy) | +76.6% (honk better) | +1.0% (honk better) | +59.3% (concord better) |
| Hysteria2 (honk eBPF vs concord TUN system) | +94.7% (honk better) | +14.0% (honk better) | -15.7% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "concord tp direct", "concord tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "concord tp vless", "concord tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "concord tp vision", "concord tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "concord tp ss", "concord tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "concord tp ss2022", "concord tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "concord tp snell6", "concord tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "concord tp hy2", "concord tun hy2"]
  y-axis "Gbps" 0 --> 163
  bar [130.061, 61.902, 60.212, 63.076, 54.671, 28.163, 17.943, 17.725, 17.88, 13.459, 25.21, 17.749, 17.379, 17.981, 13.706, 30.098, 17.825, 17.115, 27.673, 18.082, 29.609, 19.514, 19.123, 31.55, 18.505, 21.206, 15.477, 14.945, 21.307, 14.194, 6.491, 3.612, 3.591, 3.675, 3.334]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "concord tp direct", "concord tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "concord tp vless", "concord tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "concord tp vision", "concord tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "concord tp ss", "concord tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "concord tp ss2022", "concord tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "concord tp snell6", "concord tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "concord tp hy2", "concord tun hy2"]
  y-axis "MiB" 0 --> 144
  bar [43.44, 115.8, 84.82, 27.1, 47.95, 58.55, 104.89, 101.03, 27.52, 60.09, 57.87, 109.34, 99.91, 26.38, 60.07, 45.06, 88.91, 80.11, 22.31, 58.05, 46.36, 90.16, 82.5, 23.6, 58.31, 50.7, 87.32, 77.06, 23.73, 58.19, 62.16, 115.01, 101.83, 39.03, 73.72]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "concord tp direct", "concord tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "concord tp vless", "concord tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "concord tp vision", "concord tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "concord tp ss", "concord tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "concord tp ss2022", "concord tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "concord tp snell6", "concord tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "concord tp hy2", "concord tun hy2"]
  y-axis "Req/sec" 0 --> 221490
  bar [184575.1, 117911.6, 110216.6, 123435.0, 121187.8, 85126.2, 77545.4, 73833.9, 86308.3, 79945.0, 83207.5, 77002.9, 72666.9, 84539.2, 78291.7, 82460.9, 77789.4, 73982.8, 84115.2, 77686.6, 82681.1, 76276.5, 73166.8, 85011.1, 78595.6, 62621.6, 59316.7, 56567.0, 60742.7, 57277.8, 77259.4, 69013.6, 65930.0, 76479.6, 67787.8]
```

## Kernel Drop Counters (delta per iperf run)

| Scenario | Test | Non-zero counters |
|---|---|---|
| `honk_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 20255 |
| `singbox_ebpf_socket_assign_direct` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 842 |
| `singbox_ebpf_socket_assign_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 22670, `ns_proxy.Tcp.RetransSegs` 6065 |
| `singbox_tun_go_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 21102, `ns_proxy.Tcp.RetransSegs` 24287 |
| `concord_tproxy_direct` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 1111 |
| `concord_tproxy_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 933, `ns_proxy.Tcp.RetransSegs` 22316, `ns_upstream.TcpExt.PruneCalled` 8 |
| `concord_tun_system_direct` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 395 |
| `concord_tun_system_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 960, `ns_proxy.Tcp.RetransSegs` 1 |
| `honk_vless_tls` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 3 |
| `honk_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6536, `ns_proxy.Tcp.RetransSegs` 1463, `ns_upstream.Tcp.RetransSegs` 33 |
| `singbox_ebpf_vless_tls` | `tcp_1stream` | `ns_proxy.Tcp.RetransSegs` 12, `ns_upstream.Tcp.RetransSegs` 376 |
| `singbox_ebpf_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7172, `ns_proxy.Tcp.RetransSegs` 909, `ns_upstream.Tcp.RetransSegs` 5766 |
| `singbox_tun_go_vless_tls` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 30, `ns_upstream.Tcp.RetransSegs` 544 |
| `singbox_tun_go_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4214, `ns_proxy.Tcp.RetransSegs` 1615, `ns_upstream.Tcp.RetransSegs` 4748, `ns_upstream.TcpExt.PruneCalled` 13 |
| `concord_tproxy_vless_tls` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 10 |
| `concord_tproxy_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2878, `ns_proxy.Tcp.RetransSegs` 158, `ns_upstream.Tcp.RetransSegs` 54 |
| `concord_tun_system_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5125, `ns_proxy.Tcp.RetransSegs` 76, `ns_upstream.Tcp.RetransSegs` 19 |
| `honk_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 24 |
| `honk_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7439, `ns_proxy.Tcp.RetransSegs` 441, `ns_upstream.Tcp.RetransSegs` 67 |
| `singbox_ebpf_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 426 |
| `singbox_ebpf_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7478, `ns_proxy.Tcp.RetransSegs` 2122, `ns_upstream.Tcp.RetransSegs` 6333 |
| `singbox_tun_go_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 364 |
| `singbox_tun_go_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2449, `ns_proxy.Tcp.RetransSegs` 2111, `ns_upstream.Tcp.RetransSegs` 4777 |
| `concord_tproxy_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3879, `ns_proxy.Tcp.RetransSegs` 176, `ns_upstream.Tcp.RetransSegs` 78 |
| `concord_tun_system_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2758, `ns_proxy.Tcp.RetransSegs` 83, `ns_upstream.Tcp.RetransSegs` 59 |
| `honk_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 40 |
| `honk_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6660, `ns_proxy.Tcp.RetransSegs` 1412, `ns_upstream.Tcp.RetransSegs` 20 |
| `singbox_ebpf_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 136 |
| `singbox_ebpf_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3406, `ns_proxy.Tcp.RetransSegs` 1380, `ns_upstream.Tcp.RetransSegs` 6259 |
| `singbox_tun_go_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 232 |
| `singbox_tun_go_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 1936, `ns_proxy.Tcp.RetransSegs` 1037, `ns_upstream.Tcp.RetransSegs` 5955 |
| `concord_tproxy_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4375, `ns_proxy.Tcp.RetransSegs` 696, `ns_upstream.Tcp.RetransSegs` 44 |
| `concord_tun_system_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 31 |
| `concord_tun_system_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 9922, `ns_proxy.Tcp.RetransSegs` 61, `ns_upstream.Tcp.RetransSegs` 43 |
| `honk_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6564, `ns_proxy.Tcp.RetransSegs` 976, `ns_upstream.Tcp.RetransSegs` 10 |
| `singbox_ebpf_ss_2022` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 5, `ns_upstream.TcpExt.PruneCalled` 1 |
| `singbox_ebpf_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6258, `ns_proxy.Tcp.RetransSegs` 1087, `ns_upstream.Tcp.RetransSegs` 3673, `ns_upstream.TcpExt.PruneCalled` 1 |
| `singbox_tun_go_ss_2022` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 12, `ns_upstream.Tcp.RetransSegs` 183 |
| `singbox_tun_go_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3731, `ns_proxy.Tcp.RetransSegs` 1627, `ns_upstream.Tcp.RetransSegs` 3367 |
| `concord_tproxy_ss_2022` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 4 |
| `concord_tproxy_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6326, `ns_proxy.Tcp.RetransSegs` 1001, `ns_upstream.Tcp.RetransSegs` 43 |
| `concord_tun_system_ss_2022` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 8 |
| `concord_tun_system_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3900, `ns_proxy.Tcp.RetransSegs` 76, `ns_upstream.Tcp.RetransSegs` 44 |
| `honk_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5383, `ns_proxy.Tcp.RetransSegs` 960, `ns_upstream.Tcp.RetransSegs` 10 |
| `singbox_ebpf_snell_v6` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 3 |
| `singbox_ebpf_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5977, `ns_proxy.Tcp.RetransSegs` 1181, `ns_upstream.Tcp.RetransSegs` 120 |
| `singbox_tun_go_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3326, `ns_proxy.Tcp.RetransSegs` 268, `ns_upstream.Tcp.RetransSegs` 48 |
| `concord_tproxy_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5627, `ns_proxy.Tcp.RetransSegs` 662, `ns_upstream.Tcp.RetransSegs` 28 |
| `concord_tun_system_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4833, `ns_proxy.Tcp.RetransSegs` 157, `ns_upstream.Tcp.RetransSegs` 58 |
| `honk_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 345, `ns_upstream.Tcp.RetransSegs` 3 |
| `honk_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6071 |
| `singbox_ebpf_hy2` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 1 |
| `singbox_ebpf_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7 |
| `singbox_tun_go_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 15 |
| `concord_tproxy_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 427, `ns_upstream.Tcp.RetransSegs` 20 |
| `concord_tproxy_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2007 |
| `concord_tun_system_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 134, `ns_upstream.Tcp.RetransSegs` 8 |
| `concord_tun_system_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 20 |
