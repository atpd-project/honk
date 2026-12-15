# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `37.08 MiB` | **sing-box binary**: `84.78 MiB` (`sing-box version testing-ebpf-56352b9`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns
- **Upstream Mode**: `dual-end (honk↔honk vs sing-box↔sing-box) + shoes`

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | TCP 8s DL (Gbps) | TCP CPU% | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | UDP CPU% | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 88.6 | 44.63 | 46.3 | 130.908 | 131.903 | 0.2 | 187232.1 / 2.8 | 29156.9 | 56869.6 / 0.819 | 0.2 | 83150.6 (0.818) | 41.53 |
| `singbox_ebpf_socket_assign_direct` | 148.7 | 64.37 | 115.07 | 64.048 | 64.916 | 75.0 | 120599.4 / 2.92 | 7733.5 | 70333.4 / 0.999 | 147.9 | 36298.2 (1.103) | 106.48 |
| `singbox_tun_go_direct` | 209.2 | 61.5 | 85.39 | 62.386 | 62.336 | 77.5 | 111470.4 / 3.07 | 6098.5 | 68461.5 / 1.2 | 49.3 | 35621.9 (0.822) | 85.39 |
| `honk_vless_tls` | 92.3 | 52.37 | 54.18 | 28.801 | 25.01 | 142.1 | 87500.5 / 3.31 | 2531.6 | - | - | - | - |
| `honk_shoes_vless_tls` | 109.9 | 48.18 | 58.78 | 22.908 | 25.698 | 110.4 | 85393.8 / 3.47 | 2560.7 | - | - | - | - |
| `singbox_ebpf_vless_tls` | 150.3 | 65.83 | 109.64 | 17.706 | 17.16 | 143.3 | 77182.3 / 4.19 | 2067.4 | - | - | - | - |
| `singbox_tun_go_vless_tls` | 139.8 | 62.81 | 99.02 | 17.169 | 16.387 | 144.3 | 72274.8 / 4.6 | 1982.2 | - | - | - | - |
| `honk_vless_vision` | 90.2 | 55.49 | 68.73 | 22.405 | 20.2 | 165.0 | 82467.7 / 3.34 | 2455.6 | - | - | - | - |
| `honk_shoes_vless_vision` | 90.6 | 61.71 | 67.49 | 20.323 | 20.248 | 143.5 | 80915.4 / 3.5 | 2526.9 | - | - | - | - |
| `singbox_ebpf_vless_vision` | 152.2 | 65.84 | 108.02 | 17.57 | 16.591 | 146.8 | 76289.6 / 4.14 | 3081.0 | - | - | - | - |
| `singbox_tun_go_vless_vision` | 135.3 | 64.39 | 99.81 | 16.579 | 15.929 | 150.2 | 72272.1 / 4.23 | 2866.7 | - | - | - | - |
| `honk_ss_aead` | 91.6 | 56.93 | 60.89 | 29.006 | 21.274 | 171.4 | 84220.1 / 3.34 | 3103.6 | - | - | - | - |
| `honk_shoes_ss_aead` | 84.0 | 53.14 | 56.84 | 24.282 | 19.237 | 143.8 | 84752.6 / 3.29 | 3106.9 | - | - | - | - |
| `singbox_ebpf_ss_aead` | 148.3 | 65.04 | 87.9 | 16.897 | 15.949 | 146.1 | 76281.3 / 3.98 | 9892.7 | - | - | - | - |
| `singbox_tun_go_ss_aead` | 150.2 | 63.38 | 82.34 | 16.088 | 15.235 | 144.9 | 71962.1 / 4.22 | 7364.8 | - | - | - | - |
| `honk_ss_2022` | 88.7 | 59.52 | 59.52 | 26.078 | 15.154 | 182.4 | 82030.4 / 3.31 | 3116.2 | - | - | - | - |
| `singbox_ebpf_ss_2022` | 150.0 | 65.47 | 90.96 | 18.277 | 20.313 | 136.8 | 76479.1 / 3.9 | 8255.4 | - | - | - | - |
| `singbox_tun_go_ss_2022` | 146.8 | 62.2 | 81.62 | 18.31 | 19.496 | 137.9 | 72009.8 / 4.18 | 6699.6 | - | - | - | - |
| `honk_snell_v6` | 88.9 | 47.27 | 51.25 | 21.015 | 14.367 | 164.4 | 63432.2 / 4.18 | 2871.0 | - | - | - | - |
| `honk_shoes_snell_v6` | 105.3 | 53.79 | 56.78 | 20.355 | 12.585 | 154.4 | 60595.8 / 4.37 | 1521.3 | - | - | - | - |
| `singbox_ebpf_snell_v6` | 149.7 | 65.49 | 88.25 | 14.959 | 14.544 | 183.6 | 59337.4 / 5.15 | 4415.6 | - | - | - | - |
| `singbox_tun_go_snell_v6` | 151.1 | 62.55 | 78.11 | 14.872 | 14.004 | 184.7 | 56526.8 / 5.42 | 3655.1 | - | - | - | - |
| `honk_hy2` | 82.6 | 47.75 | 66.14 | 6.048 | 6.129 | 134.1 | 77239.9 / 3.27 | 15767.9 | - | - | - | - |
| `honk_shoes_hy2` | 90.8 | 53.85 | 62.69 | 5.918 | 5.519 | 125.3 | 77816.5 / 3.28 | 14774.0 | - | - | - | - |
| `singbox_ebpf_hy2` | 152.4 | 68.04 | 113.6 | 3.501 | 3.599 | 142.0 | 66625.7 / 4.08 | 13093.6 | - | - | - | - |
| `singbox_tun_go_hy2` | 137.6 | 65.69 | 103.67 | 3.498 | 3.447 | 143.2 | 64290.6 / 4.07 | 9451.2 | - | - | - | - |

## Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go |
|---|---:|---:|---:|
| **Direct** | 130.91G / 187.2k / 46.3M | 64.05G / 120.6k / 115.1M | 62.39G / 111.5k / 85.4M |
| **VLESS+TLS** | 28.80G / 87.5k / 54.2M | 17.71G / 77.2k / 109.6M | 17.17G / 72.3k / 99.0M |
| **VLESS+Vision** | 22.41G / 82.5k / 68.7M | 17.57G / 76.3k / 108.0M | 16.58G / 72.3k / 99.8M |
| **SS AEAD** | 29.01G / 84.2k / 60.9M | 16.90G / 76.3k / 87.9M | 16.09G / 72.0k / 82.3M |
| **SS-2022** | 26.08G / 82.0k / 59.5M | 18.28G / 76.5k / 91.0M | 18.31G / 72.0k / 81.6M |
| **Snell v6** | 21.02G / 63.4k / 51.2M | 14.96G / 59.3k / 88.2M | 14.87G / 56.5k / 78.1M |
| **Hysteria2** | 6.05G / 77.2k / 66.1M | 3.50G / 66.6k / 113.6M | 3.50G / 64.3k / 103.7M |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +104.4% (honk better) | +55.3% (honk better) | -59.8% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +109.8% (honk better) | +68.0% (honk better) | -45.8% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +62.7% (honk better) | +13.4% (honk better) | -50.6% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +67.8% (honk better) | +21.1% (honk better) | -45.3% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box eBPF) | +27.5% (honk better) | +8.1% (honk better) | -36.4% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box TUN Go stack) | +35.1% (honk better) | +14.1% (honk better) | -31.1% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +71.7% (honk better) | +10.4% (honk better) | -30.7% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +80.3% (honk better) | +17.0% (honk better) | -26.1% (honk better) |
| Shadowsocks 2022 (honk eBPF vs sing-box eBPF) | +42.7% (honk better) | +7.3% (honk better) | -34.6% (honk better) |
| Shadowsocks 2022 (honk eBPF vs sing-box TUN Go stack) | +42.4% (honk better) | +13.9% (honk better) | -27.1% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +40.5% (honk better) | +6.9% (honk better) | -41.9% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +41.3% (honk better) | +12.2% (honk better) | -34.4% (honk better) |
| Hysteria2 (honk eBPF vs sing-box eBPF) | +72.8% (honk better) | +15.9% (honk better) | -41.8% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | +72.9% (honk better) | +20.1% (honk better) | -36.2% (honk better) |

## Server 1v1 Comparison (`honk` server vs `shoes`, `honk` eBPF client)

| Protocol | `honk` Up (Gbps) | `shoes` Up (Gbps) | Up Δ | `honk` Down (Gbps) | `shoes` Down (Gbps) | Down Δ | `honk` KA (RPS) | `shoes` KA (RPS) | KA Δ | `honk` CPS (RPS) | `shoes` CPS (RPS) | CPS Δ |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **VLESS+TLS** | 28.801 | 22.908 | +25.7% | 25.010 | 25.698 | -2.7% | 87500.5 | 85393.8 | +2.5% | 2531.6 | 2560.7 | -1.1% |
| **VLESS+Vision** | 22.405 | 20.323 | +10.2% | 20.200 | 20.248 | -0.2% | 82467.7 | 80915.4 | +1.9% | 2455.6 | 2526.9 | -2.8% |
| **SS AEAD** | 29.006 | 24.282 | +19.5% | 21.274 | 19.237 | +10.6% | 84220.1 | 84752.6 | -0.6% | 3103.6 | 3106.9 | -0.1% |
| **Snell v6** | 21.015 | 20.355 | +3.2% | 14.367 | 12.585 | +14.2% | 63432.2 | 60595.8 | +4.7% | 2871.0 | 1521.3 | +88.7% |
| **Hysteria2** | 6.048 | 5.918 | +2.2% | 6.129 | 5.519 | +11.1% | 77239.9 | 77816.5 | -0.7% | 15767.9 | 14774.0 | +6.7% |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "honk vless", "shoes vless", "sb ebpf vless", "sb tun vless", "honk vision", "shoes vision", "sb ebpf vision", "sb tun vision", "honk ss", "shoes ss", "sb ebpf ss", "sb tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "honk snell6", "shoes snell6", "sb ebpf snell6", "sb tun snell6", "honk hy2", "shoes hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "Gbps" 0 --> 164
  bar [130.908, 64.048, 62.386, 28.801, 22.908, 17.706, 17.169, 22.405, 20.323, 17.57, 16.579, 29.006, 24.282, 16.897, 16.088, 26.078, 18.277, 18.31, 21.015, 20.355, 14.959, 14.872, 6.048, 5.918, 3.501, 3.498]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "honk vless", "shoes vless", "sb ebpf vless", "sb tun vless", "honk vision", "shoes vision", "sb ebpf vision", "sb tun vision", "honk ss", "shoes ss", "sb ebpf ss", "sb tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "honk snell6", "shoes snell6", "sb ebpf snell6", "sb tun snell6", "honk hy2", "shoes hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "MiB" 0 --> 143
  bar [46.3, 115.07, 85.39, 54.18, 58.78, 109.64, 99.02, 68.73, 67.49, 108.02, 99.81, 60.89, 56.84, 87.9, 82.34, 59.52, 90.96, 81.62, 51.25, 56.78, 88.25, 78.11, 66.14, 62.69, 113.6, 103.67]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "honk vless", "shoes vless", "sb ebpf vless", "sb tun vless", "honk vision", "shoes vision", "sb ebpf vision", "sb tun vision", "honk ss", "shoes ss", "sb ebpf ss", "sb tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "honk snell6", "shoes snell6", "sb ebpf snell6", "sb tun snell6", "honk hy2", "shoes hy2", "sb ebpf hy2", "sb tun hy2"]
  y-axis "Req/sec" 0 --> 224678
  bar [187232.1, 120599.4, 111470.4, 87500.5, 85393.8, 77182.3, 72274.8, 82467.7, 80915.4, 76289.6, 72272.1, 84220.1, 84752.6, 76281.3, 71962.1, 82030.4, 76479.1, 72009.8, 63432.2, 60595.8, 59337.4, 56526.8, 77239.9, 77816.5, 66625.7, 64290.6]
```

## Kernel Drop Counters (delta per iperf run)

| Scenario | Test | Non-zero counters |
|---|---|---|
| `honk_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3329 |
| `honk_direct` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 28928 |
| `singbox_ebpf_socket_assign_direct` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 1585 |
| `singbox_ebpf_socket_assign_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 800, `ns_proxy.Tcp.RetransSegs` 8752 |
| `singbox_ebpf_socket_assign_direct` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 923 |
| `singbox_tun_go_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 924, `ns_proxy.Tcp.RetransSegs` 18294, `ns_upstream.TcpExt.PruneCalled` 2 |
| `singbox_tun_go_direct` | `tcp_8stream_dl` | `ns_client.TcpExt.PruneCalled` 9, `ns_proxy.Tcp.RetransSegs` 35237, `ns_upstream.Tcp.RetransSegs` 1032 |
| `honk_vless_tls` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 14 |
| `honk_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6996, `ns_proxy.Tcp.RetransSegs` 1163, `ns_upstream.Tcp.RetransSegs` 18, `ns_upstream.TcpExt.PruneCalled` 1 |
| `honk_vless_tls` | `tcp_8stream_dl` | `ns_client.Tcp.RetransSegs` 28, `ns_upstream.Tcp.RetransSegs` 25000 |
| `honk_shoes_vless_tls` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 4, `ns_upstream.Tcp.RetransSegs` 4 |
| `honk_shoes_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 9811, `ns_proxy.Tcp.RetransSegs` 1573, `ns_upstream.Tcp.RetransSegs` 15 |
| `honk_shoes_vless_tls` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 27059 |
| `singbox_ebpf_vless_tls` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 301 |
| `singbox_ebpf_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6598, `ns_proxy.Tcp.RetransSegs` 1616, `ns_upstream.Tcp.RetransSegs` 5412, `ns_upstream.TcpExt.PruneCalled` 2 |
| `singbox_ebpf_vless_tls` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 3622 |
| `singbox_tun_go_vless_tls` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 72, `ns_upstream.Tcp.RetransSegs` 358 |
| `singbox_tun_go_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2990, `ns_proxy.Tcp.RetransSegs` 1084, `ns_upstream.Tcp.RetransSegs` 5486 |
| `singbox_tun_go_vless_tls` | `tcp_8stream_dl` | `ns_proxy.Tcp.RetransSegs` 278, `ns_upstream.Tcp.RetransSegs` 4790 |
| `honk_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7551, `ns_proxy.Tcp.RetransSegs` 511, `ns_upstream.Tcp.RetransSegs` 139 |
| `honk_vless_vision` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 10701 |
| `honk_shoes_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 20 |
| `honk_shoes_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 8222, `ns_proxy.Tcp.RetransSegs` 823, `ns_upstream.Tcp.RetransSegs` 59, `ns_upstream.TcpExt.PruneCalled` 2 |
| `honk_shoes_vless_vision` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 13968, `ns_upstream.TcpExt.PruneCalled` 1 |
| `singbox_ebpf_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 276 |
| `singbox_ebpf_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7228, `ns_proxy.Tcp.RetransSegs` 1472, `ns_upstream.Tcp.RetransSegs` 5127 |
| `singbox_ebpf_vless_vision` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 4259 |
| `singbox_tun_go_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 266 |
| `singbox_tun_go_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2473, `ns_proxy.Tcp.RetransSegs` 1418, `ns_upstream.Tcp.RetransSegs` 4520, `ns_upstream.TcpExt.PruneCalled` 1 |
| `singbox_tun_go_vless_vision` | `tcp_8stream_dl` | `ns_proxy.Tcp.RetransSegs` 251, `ns_upstream.Tcp.RetransSegs` 4010 |
| `honk_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 5 |
| `honk_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6943, `ns_proxy.Tcp.RetransSegs` 1879, `ns_upstream.Tcp.RetransSegs` 25 |
| `honk_ss_aead` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 13139 |
| `honk_shoes_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 9519, `ns_proxy.Tcp.RetransSegs` 1312, `ns_upstream.Tcp.RetransSegs` 34 |
| `honk_shoes_ss_aead` | `tcp_8stream_dl` | `ns_client.Tcp.RetransSegs` 42, `ns_upstream.Tcp.RetransSegs` 5612 |
| `singbox_ebpf_ss_aead` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 6, `ns_upstream.Tcp.RetransSegs` 317 |
| `singbox_ebpf_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3338, `ns_proxy.Tcp.RetransSegs` 1093, `ns_upstream.Tcp.RetransSegs` 5293, `ns_upstream.TcpExt.PruneCalled` 2 |
| `singbox_ebpf_ss_aead` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 3903 |
| `singbox_tun_go_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 266 |
| `singbox_tun_go_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 1960, `ns_proxy.Tcp.RetransSegs` 960, `ns_upstream.Tcp.RetransSegs` 4804, `ns_upstream.TcpExt.PruneCalled` 6 |
| `singbox_tun_go_ss_aead` | `tcp_8stream_dl` | `ns_proxy.Tcp.RetransSegs` 313, `ns_upstream.Tcp.RetransSegs` 3609 |
| `honk_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6353, `ns_proxy.Tcp.RetransSegs` 1080, `ns_upstream.Tcp.RetransSegs` 21 |
| `honk_ss_2022` | `tcp_8stream_dl` | `ns_client.Tcp.RetransSegs` 22, `ns_upstream.Tcp.RetransSegs` 12262 |
| `singbox_ebpf_ss_2022` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 3, `ns_upstream.Tcp.RetransSegs` 109 |
| `singbox_ebpf_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6711, `ns_proxy.Tcp.RetransSegs` 1193, `ns_upstream.Tcp.RetransSegs` 1954 |
| `singbox_ebpf_ss_2022` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 6515 |
| `singbox_tun_go_ss_2022` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 222 |
| `singbox_tun_go_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3277, `ns_proxy.Tcp.RetransSegs` 1921, `ns_upstream.Tcp.RetransSegs` 2444 |
| `singbox_tun_go_ss_2022` | `tcp_8stream_dl` | `ns_proxy.Tcp.RetransSegs` 296, `ns_upstream.Tcp.RetransSegs` 14287 |
| `honk_snell_v6` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 38 |
| `honk_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6325, `ns_proxy.Tcp.RetransSegs` 1327, `ns_upstream.Tcp.RetransSegs` 8 |
| `honk_snell_v6` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 7185 |
| `honk_shoes_snell_v6` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 44 |
| `honk_shoes_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6431, `ns_proxy.Tcp.RetransSegs` 683, `ns_upstream.Tcp.RetransSegs` 34 |
| `honk_shoes_snell_v6` | `tcp_8stream_dl` | `ns_client.Tcp.RetransSegs` 28, `ns_proxy.TcpExt.PruneCalled` 15, `ns_proxy.TcpExt.RcvPruned` 2, `ns_proxy.TcpExt.TCPOFODrop` 1, `ns_proxy.TcpExt.TCPRcvQDrop` 1, `ns_upstream.Tcp.RetransSegs` 10125 |
| `singbox_ebpf_snell_v6` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 4 |
| `singbox_ebpf_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6460, `ns_proxy.Tcp.RetransSegs` 379, `ns_upstream.Tcp.RetransSegs` 55 |
| `singbox_ebpf_snell_v6` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 5217 |
| `singbox_tun_go_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3591, `ns_proxy.Tcp.RetransSegs` 311, `ns_upstream.Tcp.RetransSegs` 44 |
| `singbox_tun_go_snell_v6` | `tcp_8stream_dl` | `ns_proxy.Tcp.RetransSegs` 168, `ns_upstream.Tcp.RetransSegs` 10849 |
| `honk_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 146, `ns_upstream.Tcp.RetransSegs` 15 |
| `honk_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5807 |
| `honk_hy2` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 2735 |
| `honk_shoes_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 51, `ns_upstream.Tcp.RetransSegs` 2 |
| `honk_shoes_hy2` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 1315 |
| `singbox_ebpf_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 28 |
| `singbox_ebpf_hy2` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 15 |
| `singbox_tun_go_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 16 |
| `singbox_tun_go_hy2` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 32 |
