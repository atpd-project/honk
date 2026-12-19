# honk vs sing-box vs concord Benchmark Comparison

- **honk-core binary**: `28.30 MiB` | **sing-box binary**: `87.36 MiB` (`sing-box version testing-ebpf-feea104`) | **concord binary**: `36.00 MiB` (`main-0b9ec3d`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns
- **Upstream Mode**: `dual-end (honk↔honk vs sing-box↔sing-box; snell_v6→honk)`

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | TCP CPU% | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | UDP CPU% | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 111.6 | 55.85 | 55.98 | 125.316 | 0.1 | 188728.5 / 2.9 | 31065.3 | 58158.7 / 0.796 | 0.1 | 91182.2 (0.791) | 37.74 |
| `singbox_ebpf_socket_assign_direct` | 147.5 | 65.36 | 115.86 | 68.165 | 82.8 | 122609.0 / 2.79 | 8412.7 | 72568.9 / 0.943 | 145.1 | 37747.5 (1.073) | 106.72 |
| `singbox_tun_go_direct` | 188.6 | 62.07 | 85.15 | 66.769 | 85.4 | 113742.9 / 2.98 | 6268.7 | 68633.3 / 1.213 | 48.4 | 36062.5 (0.78) | 85.15 |
| `concord_tproxy_direct` | 25.0 | 17.77 | 27.69 | 65.081 | 74.6 | 122830.6 / 2.48 | 11949.3 | 54277.7 / 0.911 | 49.8 | 69993.3 (0.614) | 19.79 |
| `concord_tun_system_direct` | 23.5 | 19.0 | 48.09 | 53.613 | 159.1 | 121715.0 / 3.46 | 20435.3 | 55509.8 / 0.889 | 56.6 | 65795.1 (0.676) | 26.17 |
| `honk_vless_tls` | 90.9 | 45.3 | 50.8 | 29.645 | 139.5 | 86722.8 / 3.38 | - | - | - | - | - |
| `singbox_ebpf_vless_tls` | 147.0 | 66.84 | 109.11 | 18.296 | 123.5 | 78061.2 / 4.04 | - | - | - | - | - |
| `singbox_tun_go_vless_tls` | 147.4 | 63.3 | 99.92 | 18.631 | 123.5 | 74119.1 / 4.18 | - | - | - | - | - |
| `concord_tproxy_vless_tls` | 23.4 | 20.8 | 26.64 | 18.499 | 181.9 | 86156.4 / 3.29 | - | - | - | - | - |
| `concord_tun_system_vless_tls` | 23.9 | 22.25 | 60.2 | 13.872 | 195.2 | 79909.7 / 3.23 | - | - | - | - | - |
| `honk_vless_vision` | 91.3 | 45.88 | 55.48 | 25.063 | 153.1 | 82768.5 / 3.36 | - | - | - | - | - |
| `singbox_ebpf_vless_vision` | 147.4 | 65.51 | 106.38 | 17.848 | 136.1 | 76896.2 / 4.02 | - | - | - | - | - |
| `singbox_tun_go_vless_vision` | 147.4 | 62.41 | 100.51 | 17.196 | 139.0 | 72919.8 / 4.22 | - | - | - | - | - |
| `concord_tproxy_vless_vision` | 23.5 | 20.89 | 26.64 | 18.328 | 181.0 | 84604.5 / 3.3 | - | - | - | - | - |
| `concord_tun_system_vless_vision` | 23.7 | 22.3 | 60.23 | 13.762 | 194.4 | 78184.2 / 3.34 | - | - | - | - | - |
| `honk_ss_aead` | 95.6 | 48.38 | 50.42 | 30.984 | 137.9 | 83410.7 / 3.3 | - | - | - | - | - |
| `singbox_ebpf_ss_aead` | 147.0 | 65.54 | 87.87 | 18.019 | 122.8 | 78551.2 / 3.8 | - | - | - | - | - |
| `singbox_tun_go_ss_aead` | 106.6 | 61.35 | 79.38 | 18.016 | 121.0 | 74285.4 / 4.02 | - | - | - | - | - |
| `concord_tproxy_ss_aead` | 22.7 | 19.2 | 22.25 | 28.425 | 150.5 | 84970.3 / 3.37 | - | - | - | - | - |
| `concord_tun_system_ss_aead` | 23.2 | 20.74 | 58.81 | 19.123 | 182.3 | 78260.3 / 3.31 | - | - | - | - | - |
| `honk_ss_2022` | 96.4 | 57.18 | 57.63 | 31.521 | 136.1 | 83482.4 / 3.29 | - | - | - | - | - |
| `singbox_ebpf_ss_2022` | 132.8 | 65.37 | 90.56 | 19.983 | 123.0 | 77653.9 / 3.85 | - | - | - | - | - |
| `singbox_tun_go_ss_2022` | 105.9 | 61.8 | 81.2 | 20.079 | 125.4 | 73543.1 / 4.07 | - | - | - | - | - |
| `concord_tproxy_ss_2022` | 22.6 | 19.28 | 23.33 | 32.327 | 139.8 | 85054.0 / 3.33 | - | - | - | - | - |
| `concord_tun_system_ss_2022` | 23.1 | 20.94 | 58.6 | 18.989 | 182.4 | 78794.6 / 3.32 | - | - | - | - | - |
| `honk_snell_v6` | 85.6 | 50.04 | 56.34 | 22.524 | 149.4 | 64805.9 / 4.12 | - | - | - | - | - |
| `singbox_ebpf_snell_v6` | 146.3 | 66.41 | 86.56 | 15.66 | 178.6 | 59633.5 / 5.16 | - | - | - | - | - |
| `singbox_tun_go_snell_v6` | 144.9 | 61.99 | 76.11 | 15.363 | 178.0 | 56885.1 / 5.47 | - | - | - | - | - |
| `concord_tproxy_snell_v6` | 22.7 | 18.99 | 23.47 | 21.411 | 156.0 | 60739.3 / 4.47 | - | - | - | - | - |
| `concord_tun_system_snell_v6` | 23.7 | 20.58 | 57.93 | 14.684 | 182.2 | 57487.3 / 4.79 | - | - | - | - | - |
| `honk_hy2` | 83.5 | 51.38 | 67.15 | 6.666 | 116.6 | 77489.8 / 3.15 | - | - | - | - | - |
| `singbox_ebpf_hy2` | 161.7 | 69.06 | 116.5 | 3.548 | 127.7 | 68251.7 / 3.76 | - | - | - | - | - |
| `singbox_tun_go_hy2` | 148.6 | 66.55 | 101.04 | 3.504 | 127.2 | 65517.8 / 3.93 | - | - | - | - | - |
| `concord_tproxy_hy2` | 25.0 | 22.08 | 38.88 | 3.683 | 119.1 | 76509.1 / 3.17 | - | - | - | - | - |
| `concord_tun_system_hy2` | 25.2 | 22.88 | 73.81 | 3.497 | 126.8 | 67865.9 / 3.45 | - | - | - | - | - |

## Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go | `concord` TProxy | `concord` TUN sys |
|---|---:|---:|---:|---:|---:|
| **Direct** | 125.32G / 188.7k / 56.0M | 68.17G / 122.6k / 115.9M | 66.77G / 113.7k / 85.2M | 65.08G / 122.8k / 27.7M | 53.61G / 121.7k / 48.1M |
| **VLESS+TLS** | 29.64G / 86.7k / 50.8M | 18.30G / 78.1k / 109.1M | 18.63G / 74.1k / 99.9M | 18.50G / 86.2k / 26.6M | 13.87G / 79.9k / 60.2M |
| **VLESS+Vision** | 25.06G / 82.8k / 55.5M | 17.85G / 76.9k / 106.4M | 17.20G / 72.9k / 100.5M | 18.33G / 84.6k / 26.6M | 13.76G / 78.2k / 60.2M |
| **SS AEAD** | 30.98G / 83.4k / 50.4M | 18.02G / 78.6k / 87.9M | 18.02G / 74.3k / 79.4M | 28.43G / 85.0k / 22.2M | 19.12G / 78.3k / 58.8M |
| **SS-2022** | 31.52G / 83.5k / 57.6M | 19.98G / 77.7k / 90.6M | 20.08G / 73.5k / 81.2M | 32.33G / 85.1k / 23.3M | 18.99G / 78.8k / 58.6M |
| **Snell v6** | 22.52G / 64.8k / 56.3M | 15.66G / 59.6k / 86.6M | 15.36G / 56.9k / 76.1M | 21.41G / 60.7k / 23.5M | 14.68G / 57.5k / 57.9M |
| **Hysteria2** | 6.67G / 77.5k / 67.2M | 3.55G / 68.3k / 116.5M | 3.50G / 65.5k / 101.0M | 3.68G / 76.5k / 38.9M | 3.50G / 67.9k / 73.8M |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +83.8% (honk better) | +53.9% (honk better) | -51.7% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +87.7% (honk better) | +65.9% (honk better) | -34.3% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +62.0% (honk better) | +11.1% (honk better) | -53.4% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +59.1% (honk better) | +17.0% (honk better) | -49.2% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box eBPF) | +40.4% (honk better) | +7.6% (honk better) | -47.8% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box TUN Go stack) | +45.7% (honk better) | +13.5% (honk better) | -44.8% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +72.0% (honk better) | +6.2% (honk better) | -42.6% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +72.0% (honk better) | +12.3% (honk better) | -36.5% (honk better) |
| Shadowsocks 2022 (honk eBPF vs sing-box eBPF) | +57.7% (honk better) | +7.5% (honk better) | -36.4% (honk better) |
| Shadowsocks 2022 (honk eBPF vs sing-box TUN Go stack) | +57.0% (honk better) | +13.5% (honk better) | -29.0% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +43.8% (honk better) | +8.7% (honk better) | -34.9% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +46.6% (honk better) | +13.9% (honk better) | -26.0% (honk better) |
| Hysteria2 (honk eBPF vs sing-box eBPF) | +87.9% (honk better) | +13.5% (honk better) | -42.4% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | +90.2% (honk better) | +18.3% (honk better) | -33.5% (honk better) |
| Direct (honk eBPF vs concord TProxy) | +92.6% (honk better) | +53.6% (honk better) | +102.2% (concord better) |
| Direct (honk eBPF vs concord TUN system) | +133.7% (honk better) | +55.1% (honk better) | +16.4% (concord better) |
| VLESS+TLS (honk eBPF vs concord TProxy) | +60.3% (honk better) | +0.7% (honk better) | +90.7% (concord better) |
| VLESS+TLS (honk eBPF vs concord TUN system) | +113.7% (honk better) | +8.5% (honk better) | -15.6% (honk better) |
| VLESS+Vision (honk eBPF vs concord TProxy) | +36.7% (honk better) | -2.2% (concord better) | +108.3% (concord better) |
| VLESS+Vision (honk eBPF vs concord TUN system) | +82.1% (honk better) | +5.9% (honk better) | -7.9% (honk better) |
| Shadowsocks AEAD (honk eBPF vs concord TProxy) | +9.0% (honk better) | -1.8% (concord better) | +126.6% (concord better) |
| Shadowsocks AEAD (honk eBPF vs concord TUN system) | +62.0% (honk better) | +6.6% (honk better) | -14.3% (honk better) |
| Shadowsocks 2022 (honk eBPF vs concord TProxy) | -2.5% (concord better) | -1.8% (concord better) | +147.0% (concord better) |
| Shadowsocks 2022 (honk eBPF vs concord TUN system) | +66.0% (honk better) | +5.9% (honk better) | -1.7% (honk better) |
| Snell v6 (honk eBPF vs concord TProxy) | +5.2% (honk better) | +6.7% (honk better) | +140.1% (concord better) |
| Snell v6 (honk eBPF vs concord TUN system) | +53.4% (honk better) | +12.7% (honk better) | -2.7% (honk better) |
| Hysteria2 (honk eBPF vs concord TProxy) | +81.0% (honk better) | +1.3% (honk better) | +72.7% (concord better) |
| Hysteria2 (honk eBPF vs concord TUN system) | +90.6% (honk better) | +14.2% (honk better) | -9.0% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "concord tp direct", "concord tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "concord tp vless", "concord tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "concord tp vision", "concord tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "concord tp ss", "concord tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "concord tp ss2022", "concord tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "concord tp snell6", "concord tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "concord tp hy2", "concord tun hy2"]
  y-axis "Gbps" 0 --> 157
  bar [125.316, 68.165, 66.769, 65.081, 53.613, 29.645, 18.296, 18.631, 18.499, 13.872, 25.063, 17.848, 17.196, 18.328, 13.762, 30.984, 18.019, 18.016, 28.425, 19.123, 31.521, 19.983, 20.079, 32.327, 18.989, 22.524, 15.66, 15.363, 21.411, 14.684, 6.666, 3.548, 3.504, 3.683, 3.497]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "concord tp direct", "concord tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "concord tp vless", "concord tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "concord tp vision", "concord tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "concord tp ss", "concord tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "concord tp ss2022", "concord tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "concord tp snell6", "concord tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "concord tp hy2", "concord tun hy2"]
  y-axis "MiB" 0 --> 145
  bar [55.98, 115.86, 85.15, 27.69, 48.09, 50.8, 109.11, 99.92, 26.64, 60.2, 55.48, 106.38, 100.51, 26.64, 60.23, 50.42, 87.87, 79.38, 22.25, 58.81, 57.63, 90.56, 81.2, 23.33, 58.6, 56.34, 86.56, 76.11, 23.47, 57.93, 67.15, 116.5, 101.04, 38.88, 73.81]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "concord tp direct", "concord tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "concord tp vless", "concord tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "concord tp vision", "concord tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "concord tp ss", "concord tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "concord tp ss2022", "concord tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "concord tp snell6", "concord tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "concord tp hy2", "concord tun hy2"]
  y-axis "Req/sec" 0 --> 226474
  bar [188728.5, 122609.0, 113742.9, 122830.6, 121715.0, 86722.8, 78061.2, 74119.1, 86156.4, 79909.7, 82768.5, 76896.2, 72919.8, 84604.5, 78184.2, 83410.7, 78551.2, 74285.4, 84970.3, 78260.3, 83482.4, 77653.9, 73543.1, 85054.0, 78794.6, 64805.9, 59633.5, 56885.1, 60739.3, 57487.3, 77489.8, 68251.7, 65517.8, 76509.1, 67865.9]
```

## Kernel Drop Counters (delta per iperf run)

| Scenario | Test | Non-zero counters |
|---|---|---|
| `honk_direct` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 138 |
| `honk_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 22 |
| `singbox_ebpf_socket_assign_direct` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 1695 |
| `singbox_ebpf_socket_assign_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 40851, `ns_proxy.Tcp.RetransSegs` 6359 |
| `singbox_tun_go_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 31187, `ns_proxy.Tcp.RetransSegs` 30740, `ns_upstream.TcpExt.PruneCalled` 2 |
| `concord_tproxy_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 1396, `ns_proxy.Tcp.RetransSegs` 39782, `ns_upstream.TcpExt.PruneCalled` 7 |
| `concord_tun_system_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 631, `ns_proxy.Tcp.RetransSegs` 245 |
| `honk_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6851, `ns_proxy.Tcp.RetransSegs` 1396, `ns_upstream.Tcp.RetransSegs` 22 |
| `singbox_ebpf_vless_tls` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 310 |
| `singbox_ebpf_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7312, `ns_proxy.Tcp.RetransSegs` 1071, `ns_upstream.Tcp.RetransSegs` 5985 |
| `singbox_tun_go_vless_tls` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 120, `ns_upstream.TcpExt.PruneCalled` 97 |
| `singbox_tun_go_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3168, `ns_proxy.Tcp.RetransSegs` 1545, `ns_upstream.Tcp.RetransSegs` 6360, `ns_upstream.TcpExt.PruneCalled` 8 |
| `concord_tproxy_vless_tls` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 40 |
| `concord_tproxy_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4453, `ns_proxy.Tcp.RetransSegs` 176, `ns_upstream.Tcp.RetransSegs` 38 |
| `concord_tun_system_vless_tls` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 1 |
| `concord_tun_system_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4234, `ns_proxy.Tcp.RetransSegs` 58, `ns_upstream.Tcp.RetransSegs` 35 |
| `honk_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 26 |
| `honk_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7270, `ns_proxy.Tcp.RetransSegs` 337, `ns_upstream.Tcp.RetransSegs` 79 |
| `singbox_ebpf_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 469 |
| `singbox_ebpf_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7345, `ns_proxy.Tcp.RetransSegs` 1880, `ns_upstream.Tcp.RetransSegs` 3570, `ns_upstream.TcpExt.PruneCalled` 6 |
| `singbox_tun_go_vless_vision` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 57, `ns_upstream.Tcp.RetransSegs` 343 |
| `singbox_tun_go_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2369, `ns_proxy.Tcp.RetransSegs` 2134, `ns_upstream.Tcp.RetransSegs` 4440, `ns_upstream.TcpExt.PruneCalled` 14 |
| `concord_tproxy_vless_vision` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 19 |
| `concord_tproxy_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4125, `ns_proxy.Tcp.RetransSegs` 161, `ns_upstream.Tcp.RetransSegs` 54 |
| `concord_tun_system_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4164, `ns_proxy.Tcp.RetransSegs` 84, `ns_upstream.Tcp.RetransSegs` 50 |
| `honk_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 9 |
| `honk_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7109, `ns_proxy.Tcp.RetransSegs` 1583, `ns_upstream.Tcp.RetransSegs` 25 |
| `singbox_ebpf_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 195 |
| `singbox_ebpf_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3448, `ns_proxy.Tcp.RetransSegs` 831, `ns_upstream.Tcp.RetransSegs` 7107 |
| `singbox_tun_go_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 203 |
| `singbox_tun_go_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 1984, `ns_proxy.Tcp.RetransSegs` 910, `ns_upstream.Tcp.RetransSegs` 6892, `ns_upstream.TcpExt.PruneCalled` 2 |
| `concord_tproxy_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 59 |
| `concord_tproxy_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4597, `ns_proxy.Tcp.RetransSegs` 749, `ns_upstream.Tcp.RetransSegs` 30 |
| `concord_tun_system_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 65 |
| `concord_tun_system_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 8687, `ns_proxy.Tcp.RetransSegs` 65, `ns_upstream.Tcp.RetransSegs` 78 |
| `honk_ss_2022` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 5 |
| `honk_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5955, `ns_proxy.Tcp.RetransSegs` 1323, `ns_upstream.Tcp.RetransSegs` 18 |
| `singbox_ebpf_ss_2022` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 238 |
| `singbox_ebpf_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7002, `ns_proxy.Tcp.RetransSegs` 2224, `ns_upstream.Tcp.RetransSegs` 3744, `ns_upstream.TcpExt.PruneCalled` 1 |
| `singbox_tun_go_ss_2022` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 3, `ns_upstream.Tcp.RetransSegs` 280 |
| `singbox_tun_go_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3532, `ns_proxy.Tcp.RetransSegs` 3684, `ns_upstream.Tcp.RetransSegs` 3978 |
| `concord_tproxy_ss_2022` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 1 |
| `concord_tproxy_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6414, `ns_proxy.Tcp.RetransSegs` 1218, `ns_upstream.Tcp.RetransSegs` 65 |
| `concord_tun_system_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5040, `ns_proxy.Tcp.RetransSegs` 94, `ns_upstream.Tcp.RetransSegs` 30 |
| `honk_snell_v6` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 36 |
| `honk_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6305, `ns_proxy.Tcp.RetransSegs` 1020, `ns_upstream.Tcp.RetransSegs` 28 |
| `singbox_ebpf_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6148, `ns_proxy.Tcp.RetransSegs` 287, `ns_upstream.Tcp.RetransSegs` 37 |
| `singbox_tun_go_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3050, `ns_proxy.Tcp.RetransSegs` 522, `ns_upstream.Tcp.RetransSegs` 37 |
| `concord_tproxy_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5247, `ns_proxy.Tcp.RetransSegs` 733, `ns_upstream.Tcp.RetransSegs` 5 |
| `concord_tun_system_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4083, `ns_proxy.Tcp.RetransSegs` 125, `ns_upstream.Tcp.RetransSegs` 40 |
| `honk_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 398 |
| `honk_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5318 |
| `singbox_ebpf_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 22 |
| `singbox_tun_go_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 45 |
| `singbox_tun_go_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 10 |
| `concord_tproxy_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 449 |
| `concord_tproxy_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2218 |
| `concord_tun_system_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 160, `ns_upstream.Tcp.RetransSegs` 20 |
| `concord_tun_system_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 17 |
