# honk vs sing-box vs concord Benchmark Comparison

- **honk-core binary**: `27.13 MiB` | **sing-box binary**: `87.36 MiB` (`sing-box version testing-ebpf-feea104`) | **concord binary**: `36.00 MiB` (`main-0b9ec3d`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns
- **Upstream Mode**: `dual-end (honk↔honk vs sing-box↔sing-box; snell_v6→honk)`

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | TCP CPU% | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | UDP CPU% | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 85.1 | 46.91 | 47.15 | 130.271 | 0.1 | 187256.7 / 2.82 | 30358.6 | 57354.9 / 0.808 | 0.1 | 92169.5 (0.811) | 37.63 |
| `singbox_ebpf_socket_assign_direct` | 135.7 | 65.42 | 116.01 | 62.911 | 80.9 | 119510.7 / 2.95 | 7884.0 | 70082.2 / 1.062 | 146.9 | 36657.8 (1.068) | 104.27 |
| `singbox_tun_go_direct` | 191.3 | 61.71 | 86.2 | 61.518 | 82.8 | 112254.5 / 3.03 | 6461.2 | 69986.2 / 1.194 | 49.3 | 35953.5 (0.809) | 86.2 |
| `concord_tproxy_direct` | 24.3 | 17.54 | 19.33 | 62.482 | 77.1 | 122501.2 / 2.52 | 11529.3 | 56250.6 / 0.888 | 51.3 | 71233.7 (0.571) | 19.33 |
| `concord_tun_system_direct` | 23.7 | 19.04 | 48.02 | 52.706 | 158.3 | 120538.4 / 3.47 | 20060.2 | 57097.3 / 0.89 | 57.9 | 67724.9 (0.676) | 25.2 |
| `honk_vless_tls` | 93.3 | 52.36 | 54.6 | 26.589 | 137.0 | 85828.2 / 3.39 | - | - | - | - | - |
| `singbox_ebpf_vless_tls` | 152.6 | 66.73 | 112.3 | 17.295 | 124.1 | 76512.4 / 4.13 | - | - | - | - | - |
| `singbox_tun_go_vless_tls` | 139.7 | 63.31 | 104.59 | 17.23 | 124.9 | 73307.8 / 4.26 | - | - | - | - | - |
| `concord_tproxy_vless_tls` | 24.1 | 21.07 | 27.27 | 17.744 | 179.6 | 85802.4 / 3.23 | - | - | - | - | - |
| `concord_tun_system_vless_tls` | 25.1 | 22.27 | 60.2 | 12.789 | 194.3 | 79827.1 / 3.28 | - | - | - | - | - |
| `honk_vless_vision` | 85.7 | 52.04 | 59.68 | 24.419 | 151.4 | 82520.4 / 3.38 | - | - | - | - | - |
| `singbox_ebpf_vless_vision` | 148.2 | 66.55 | 110.49 | 17.464 | 135.5 | 77622.1 / 3.97 | - | - | - | - | - |
| `singbox_tun_go_vless_vision` | 133.8 | 63.61 | 101.63 | 16.542 | 138.5 | 72950.4 / 4.18 | - | - | - | - | - |
| `concord_tproxy_vless_vision` | 23.9 | 20.88 | 26.9 | 17.585 | 179.1 | 84086.0 / 3.26 | - | - | - | - | - |
| `concord_tun_system_vless_vision` | 25.0 | 21.98 | 60.03 | 12.942 | 194.4 | 77403.4 / 3.39 | - | - | - | - | - |
| `honk_ss_aead` | 85.7 | 50.11 | 50.7 | 29.055 | 137.6 | 82710.6 / 3.31 | - | - | - | - | - |
| `singbox_ebpf_ss_aead` | 147.5 | 65.74 | 89.69 | 16.891 | 123.8 | 76320.1 / 3.92 | - | - | - | - | - |
| `singbox_tun_go_ss_aead` | 137.5 | 62.67 | 80.5 | 16.363 | 121.8 | 72916.1 / 4.11 | - | - | - | - | - |
| `concord_tproxy_ss_aead` | 23.6 | 18.98 | 22.44 | 27.01 | 149.1 | 84089.2 / 3.39 | - | - | - | - | - |
| `concord_tun_system_ss_aead` | 23.4 | 20.62 | 58.14 | 18.532 | 181.7 | 77926.7 / 3.32 | - | - | - | - | - |
| `honk_ss_2022` | 98.0 | 46.71 | 49.3 | 28.912 | 138.8 | 82826.2 / 3.38 | - | - | - | - | - |
| `singbox_ebpf_ss_2022` | 147.6 | 65.38 | 89.41 | 19.722 | 124.0 | 77358.2 / 3.89 | - | - | - | - | - |
| `singbox_tun_go_ss_2022` | 132.8 | 61.84 | 80.3 | 19.205 | 125.9 | 73401.9 / 4.05 | - | - | - | - | - |
| `concord_tproxy_ss_2022` | 23.4 | 19.23 | 23.39 | 30.879 | 139.1 | 84564.3 / 3.33 | - | - | - | - | - |
| `concord_tun_system_ss_2022` | 24.8 | 20.7 | 58.21 | 18.416 | 184.9 | 78333.5 / 3.33 | - | - | - | - | - |
| `honk_snell_v6` | 99.2 | 48.94 | 51.53 | 17.406 | 109.0 | 64347.3 / 4.18 | - | - | - | - | - |
| `singbox_ebpf_snell_v6` | 133.7 | 66.23 | 87.11 | 13.238 | 157.6 | 59973.5 / 5.13 | - | - | - | - | - |
| `singbox_tun_go_snell_v6` | 105.0 | 62.8 | 77.48 | 12.923 | 158.6 | 57348.3 / 5.4 | - | - | - | - | - |
| `concord_tproxy_snell_v6` | 23.0 | 19.06 | 23.69 | 17.618 | 132.8 | 60881.1 / 4.52 | - | - | - | - | - |
| `concord_tun_system_snell_v6` | 24.0 | 20.6 | 58.16 | 12.676 | 164.4 | 56723.2 / 4.88 | - | - | - | - | - |
| `honk_hy2` | 82.7 | 49.96 | 65.5 | 6.462 | 116.6 | 76489.2 / 3.35 | - | - | - | - | - |
| `singbox_ebpf_hy2` | 150.4 | 68.24 | 112.93 | 3.601 | 128.2 | 67192.1 / 3.84 | - | - | - | - | - |
| `singbox_tun_go_hy2` | 124.3 | 66.03 | 99.79 | 3.545 | 129.0 | 66324.6 / 3.89 | - | - | - | - | - |
| `concord_tproxy_hy2` | 24.3 | 21.8 | 38.61 | 3.62 | 119.3 | 76207.1 / 3.19 | - | - | - | - | - |
| `concord_tun_system_hy2` | 24.9 | 23.09 | 73.91 | 3.406 | 126.6 | 67897.0 / 3.52 | - | - | - | - | - |

## Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go | `concord` TProxy | `concord` TUN sys |
|---|---:|---:|---:|---:|---:|
| **Direct** | 130.27G / 187.3k / 47.1M | 62.91G / 119.5k / 116.0M | 61.52G / 112.3k / 86.2M | 62.48G / 122.5k / 19.3M | 52.71G / 120.5k / 48.0M |
| **VLESS+TLS** | 26.59G / 85.8k / 54.6M | 17.30G / 76.5k / 112.3M | 17.23G / 73.3k / 104.6M | 17.74G / 85.8k / 27.3M | 12.79G / 79.8k / 60.2M |
| **VLESS+Vision** | 24.42G / 82.5k / 59.7M | 17.46G / 77.6k / 110.5M | 16.54G / 73.0k / 101.6M | 17.59G / 84.1k / 26.9M | 12.94G / 77.4k / 60.0M |
| **SS AEAD** | 29.05G / 82.7k / 50.7M | 16.89G / 76.3k / 89.7M | 16.36G / 72.9k / 80.5M | 27.01G / 84.1k / 22.4M | 18.53G / 77.9k / 58.1M |
| **SS-2022** | 28.91G / 82.8k / 49.3M | 19.72G / 77.4k / 89.4M | 19.20G / 73.4k / 80.3M | 30.88G / 84.6k / 23.4M | 18.42G / 78.3k / 58.2M |
| **Snell v6** | 17.41G / 64.3k / 51.5M | 13.24G / 60.0k / 87.1M | 12.92G / 57.3k / 77.5M | 17.62G / 60.9k / 23.7M | 12.68G / 56.7k / 58.2M |
| **Hysteria2** | 6.46G / 76.5k / 65.5M | 3.60G / 67.2k / 112.9M | 3.54G / 66.3k / 99.8M | 3.62G / 76.2k / 38.6M | 3.41G / 67.9k / 73.9M |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +107.1% (honk better) | +56.7% (honk better) | -59.4% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +111.8% (honk better) | +66.8% (honk better) | -45.3% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +53.7% (honk better) | +12.2% (honk better) | -51.4% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +54.3% (honk better) | +17.1% (honk better) | -47.8% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box eBPF) | +39.8% (honk better) | +6.3% (honk better) | -46.0% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box TUN Go stack) | +47.6% (honk better) | +13.1% (honk better) | -41.3% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +72.0% (honk better) | +8.4% (honk better) | -43.5% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +77.6% (honk better) | +13.4% (honk better) | -37.0% (honk better) |
| Shadowsocks 2022 (honk eBPF vs sing-box eBPF) | +46.6% (honk better) | +7.1% (honk better) | -44.9% (honk better) |
| Shadowsocks 2022 (honk eBPF vs sing-box TUN Go stack) | +50.5% (honk better) | +12.8% (honk better) | -38.6% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +31.5% (honk better) | +7.3% (honk better) | -40.8% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +34.7% (honk better) | +12.2% (honk better) | -33.5% (honk better) |
| Hysteria2 (honk eBPF vs sing-box eBPF) | +79.5% (honk better) | +13.8% (honk better) | -42.0% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | +82.3% (honk better) | +15.3% (honk better) | -34.4% (honk better) |
| Direct (honk eBPF vs concord TProxy) | +108.5% (honk better) | +52.9% (honk better) | +143.9% (concord better) |
| Direct (honk eBPF vs concord TUN system) | +147.2% (honk better) | +55.4% (honk better) | -1.8% (honk better) |
| VLESS+TLS (honk eBPF vs concord TProxy) | +49.8% (honk better) | +0.0% (honk better) | +100.2% (concord better) |
| VLESS+TLS (honk eBPF vs concord TUN system) | +107.9% (honk better) | +7.5% (honk better) | -9.3% (honk better) |
| VLESS+Vision (honk eBPF vs concord TProxy) | +38.9% (honk better) | -1.9% (concord better) | +121.9% (concord better) |
| VLESS+Vision (honk eBPF vs concord TUN system) | +88.7% (honk better) | +6.6% (honk better) | -0.6% (honk better) |
| Shadowsocks AEAD (honk eBPF vs concord TProxy) | +7.6% (honk better) | -1.6% (concord better) | +125.9% (concord better) |
| Shadowsocks AEAD (honk eBPF vs concord TUN system) | +56.8% (honk better) | +6.1% (honk better) | -12.8% (honk better) |
| Shadowsocks 2022 (honk eBPF vs concord TProxy) | -6.4% (concord better) | -2.1% (concord better) | +110.8% (concord better) |
| Shadowsocks 2022 (honk eBPF vs concord TUN system) | +57.0% (honk better) | +5.7% (honk better) | -15.3% (honk better) |
| Snell v6 (honk eBPF vs concord TProxy) | -1.2% (concord better) | +5.7% (honk better) | +117.5% (concord better) |
| Snell v6 (honk eBPF vs concord TUN system) | +37.3% (honk better) | +13.4% (honk better) | -11.4% (honk better) |
| Hysteria2 (honk eBPF vs concord TProxy) | +78.5% (honk better) | +0.4% (honk better) | +69.6% (concord better) |
| Hysteria2 (honk eBPF vs concord TUN system) | +89.7% (honk better) | +12.7% (honk better) | -11.4% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "concord tp direct", "concord tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "concord tp vless", "concord tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "concord tp vision", "concord tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "concord tp ss", "concord tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "concord tp ss2022", "concord tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "concord tp snell6", "concord tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "concord tp hy2", "concord tun hy2"]
  y-axis "Gbps" 0 --> 163
  bar [130.271, 62.911, 61.518, 62.482, 52.706, 26.589, 17.295, 17.23, 17.744, 12.789, 24.419, 17.464, 16.542, 17.585, 12.942, 29.055, 16.891, 16.363, 27.01, 18.532, 28.912, 19.722, 19.205, 30.879, 18.416, 17.406, 13.238, 12.923, 17.618, 12.676, 6.462, 3.601, 3.545, 3.62, 3.406]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "concord tp direct", "concord tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "concord tp vless", "concord tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "concord tp vision", "concord tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "concord tp ss", "concord tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "concord tp ss2022", "concord tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "concord tp snell6", "concord tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "concord tp hy2", "concord tun hy2"]
  y-axis "MiB" 0 --> 145
  bar [47.15, 116.01, 86.2, 19.33, 48.02, 54.6, 112.3, 104.59, 27.27, 60.2, 59.68, 110.49, 101.63, 26.9, 60.03, 50.7, 89.69, 80.5, 22.44, 58.14, 49.3, 89.41, 80.3, 23.39, 58.21, 51.53, 87.11, 77.48, 23.69, 58.16, 65.5, 112.93, 99.79, 38.61, 73.91]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "concord tp direct", "concord tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "concord tp vless", "concord tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "concord tp vision", "concord tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "concord tp ss", "concord tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "concord tp ss2022", "concord tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "concord tp snell6", "concord tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "concord tp hy2", "concord tun hy2"]
  y-axis "Req/sec" 0 --> 224708
  bar [187256.7, 119510.7, 112254.5, 122501.2, 120538.4, 85828.2, 76512.4, 73307.8, 85802.4, 79827.1, 82520.4, 77622.1, 72950.4, 84086.0, 77403.4, 82710.6, 76320.1, 72916.1, 84089.2, 77926.7, 82826.2, 77358.2, 73401.9, 84564.3, 78333.5, 64347.3, 59973.5, 57348.3, 60881.1, 56723.2, 76489.2, 67192.1, 66324.6, 76207.1, 67897.0]
```

## Kernel Drop Counters (delta per iperf run)

| Scenario | Test | Non-zero counters |
|---|---|---|
| `honk_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 990 |
| `singbox_ebpf_socket_assign_direct` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 3292 |
| `singbox_ebpf_socket_assign_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 11999, `ns_proxy.Tcp.RetransSegs` 6272 |
| `singbox_tun_go_direct` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 1 |
| `singbox_tun_go_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 56413, `ns_proxy.Tcp.RetransSegs` 29528, `ns_upstream.TcpExt.PruneCalled` 6 |
| `concord_tproxy_direct` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 1013 |
| `concord_tproxy_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 62003, `ns_proxy.Tcp.RetransSegs` 28121 |
| `concord_tun_system_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 155, `ns_proxy.Tcp.RetransSegs` 5 |
| `honk_vless_tls` | `tcp_1stream` | `ns_proxy.Tcp.RetransSegs` 1 |
| `honk_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5655, `ns_proxy.Tcp.RetransSegs` 949, `ns_upstream.Tcp.RetransSegs` 17 |
| `singbox_ebpf_vless_tls` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 304 |
| `singbox_ebpf_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6264, `ns_proxy.Tcp.RetransSegs` 2311, `ns_upstream.Tcp.RetransSegs` 6554 |
| `singbox_tun_go_vless_tls` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 446 |
| `singbox_tun_go_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3452, `ns_proxy.Tcp.RetransSegs` 1383, `ns_upstream.Tcp.RetransSegs` 5143 |
| `concord_tproxy_vless_tls` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 9 |
| `concord_tproxy_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4436, `ns_proxy.Tcp.RetransSegs` 178, `ns_upstream.Tcp.RetransSegs` 35 |
| `concord_tun_system_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 1263, `ns_proxy.Tcp.RetransSegs` 69, `ns_upstream.Tcp.RetransSegs` 31 |
| `honk_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 30 |
| `honk_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7454, `ns_proxy.Tcp.RetransSegs` 425, `ns_upstream.Tcp.RetransSegs` 46 |
| `singbox_ebpf_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 369 |
| `singbox_ebpf_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7125, `ns_proxy.Tcp.RetransSegs` 1925, `ns_upstream.Tcp.RetransSegs` 6108 |
| `singbox_tun_go_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 272 |
| `singbox_tun_go_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2599, `ns_proxy.Tcp.RetransSegs` 1474, `ns_upstream.Tcp.RetransSegs` 3411, `ns_upstream.TcpExt.PruneCalled` 3 |
| `concord_tproxy_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3254, `ns_proxy.Tcp.RetransSegs` 205, `ns_upstream.Tcp.RetransSegs` 35 |
| `concord_tun_system_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4100, `ns_proxy.Tcp.RetransSegs` 75, `ns_upstream.Tcp.RetransSegs` 59 |
| `honk_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6524, `ns_proxy.Tcp.RetransSegs` 1156, `ns_upstream.Tcp.RetransSegs` 22 |
| `singbox_ebpf_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 173 |
| `singbox_ebpf_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3144, `ns_proxy.Tcp.RetransSegs` 1496, `ns_upstream.Tcp.RetransSegs` 4596, `ns_upstream.TcpExt.PruneCalled` 2 |
| `singbox_tun_go_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 206 |
| `singbox_tun_go_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 1914, `ns_proxy.Tcp.RetransSegs` 1073, `ns_upstream.Tcp.RetransSegs` 4167 |
| `concord_tproxy_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4597, `ns_proxy.Tcp.RetransSegs` 826, `ns_upstream.Tcp.RetransSegs` 24 |
| `concord_tun_system_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 41 |
| `concord_tun_system_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 9831, `ns_proxy.Tcp.RetransSegs` 62, `ns_upstream.Tcp.RetransSegs` 42 |
| `honk_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6692, `ns_proxy.Tcp.RetransSegs` 1221, `ns_upstream.Tcp.RetransSegs` 27 |
| `singbox_ebpf_ss_2022` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 190 |
| `singbox_ebpf_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6371, `ns_proxy.Tcp.RetransSegs` 2766, `ns_upstream.Tcp.RetransSegs` 4164 |
| `singbox_tun_go_ss_2022` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 105 |
| `singbox_tun_go_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3689, `ns_proxy.Tcp.RetransSegs` 1744, `ns_upstream.Tcp.RetransSegs` 3945 |
| `concord_tproxy_ss_2022` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 4 |
| `concord_tproxy_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6885, `ns_proxy.Tcp.RetransSegs` 1200, `ns_upstream.Tcp.RetransSegs` 35 |
| `concord_tun_system_ss_2022` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 225, `ns_upstream.Tcp.RetransSegs` 32 |
| `concord_tun_system_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5133, `ns_proxy.Tcp.RetransSegs` 97, `ns_upstream.Tcp.RetransSegs` 47 |
| `honk_snell_v6` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 96 |
| `honk_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5566, `ns_proxy.Tcp.RetransSegs` 865, `ns_upstream.Tcp.RetransSegs` 472, `ns_upstream.TcpExt.PruneCalled` 18 |
| `singbox_ebpf_snell_v6` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 7 |
| `singbox_ebpf_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6950, `ns_proxy.Tcp.RetransSegs` 831, `ns_upstream.Tcp.RetransSegs` 1171, `ns_upstream.TcpExt.PruneCalled` 51 |
| `singbox_tun_go_snell_v6` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 12 |
| `singbox_tun_go_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4126, `ns_proxy.Tcp.RetransSegs` 858, `ns_upstream.Tcp.RetransSegs` 1569 |
| `concord_tproxy_snell_v6` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 1, `ns_proxy.Tcp.RetransSegs` 18, `ns_upstream.Tcp.RetransSegs` 73 |
| `concord_tproxy_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5638, `ns_proxy.Tcp.RetransSegs` 1047, `ns_upstream.Tcp.RetransSegs` 246, `ns_upstream.TcpExt.PruneCalled` 122 |
| `concord_tun_system_snell_v6` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 1018, `ns_upstream.Tcp.RetransSegs` 2 |
| `concord_tun_system_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2243, `ns_proxy.Tcp.RetransSegs` 310, `ns_upstream.Tcp.RetransSegs` 1380 |
| `honk_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 347 |
| `honk_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6004 |
| `singbox_ebpf_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 15 |
| `singbox_tun_go_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 11 |
| `concord_tproxy_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 435, `ns_upstream.Tcp.RetransSegs` 33 |
| `concord_tproxy_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2007 |
| `concord_tun_system_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 144, `ns_upstream.Tcp.RetransSegs` 14 |
| `concord_tun_system_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 500 |
