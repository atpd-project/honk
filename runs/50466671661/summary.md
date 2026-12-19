# honk vs sing-box vs concord Benchmark Comparison

- **honk-core binary**: `28.40 MiB` | **sing-box binary**: `87.36 MiB` (`sing-box version testing-ebpf-feea104`) | **concord binary**: `36.00 MiB` (`main-0b9ec3d`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns
- **Upstream Mode**: `dual-end (honk↔honk vs sing-box↔sing-box; snell_v6→honk)`

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | TCP CPU% | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | UDP CPU% | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_direct` | 93.1 | 47.73 | 49.85 | 125.948 | 0.2 | 187348.1 / 3.06 | 30063.2 | 56700.8 / 0.827 | 0.2 | 83044.5 (0.783) | 37.48 |
| `singbox_ebpf_socket_assign_direct` | 136.0 | 65.32 | 114.22 | 64.194 | 80.9 | 120173.9 / 2.89 | 7866.9 | 70257.3 / 1.076 | 147.1 | 36213.4 (1.126) | 104.95 |
| `singbox_tun_go_direct` | 206.2 | 62.84 | 87.69 | 61.687 | 86.9 | 111682.9 / 3.11 | 6201.8 | 69014.1 / 1.2 | 48.9 | 35683.2 (0.824) | 87.69 |
| `concord_tproxy_direct` | 25.0 | 17.77 | 27.81 | 60.951 | 76.5 | 121533.8 / 2.49 | 11016.2 | 54497.8 / 0.924 | 50.3 | 69670.8 (0.593) | 19.91 |
| `concord_tun_system_direct` | 24.4 | 19.03 | 48.25 | 54.685 | 158.6 | 121306.0 / 3.45 | 20220.6 | 55217.5 / 0.919 | 56.4 | 65749.0 (0.688) | 26.14 |
| `honk_vless_tls` | 82.5 | 45.41 | 50.12 | 29.244 | 138.7 | 86499.9 / 3.41 | - | - | - | - | - |
| `singbox_ebpf_vless_tls` | 148.1 | 66.31 | 113.4 | 17.988 | 124.5 | 77617.4 / 4.02 | - | - | - | - | - |
| `singbox_tun_go_vless_tls` | 133.6 | 63.32 | 102.16 | 17.47 | 125.3 | 73365.4 / 4.2 | - | - | - | - | - |
| `concord_tproxy_vless_tls` | 23.7 | 20.97 | 26.81 | 17.793 | 180.0 | 85389.8 / 3.32 | - | - | - | - | - |
| `concord_tun_system_vless_tls` | 24.1 | 22.29 | 59.71 | 12.933 | 194.7 | 79176.1 / 3.3 | - | - | - | - | - |
| `honk_vless_vision` | 93.2 | 44.86 | 54.66 | 24.326 | 152.3 | 81347.4 / 3.42 | - | - | - | - | - |
| `singbox_ebpf_vless_vision` | 137.8 | 66.24 | 112.22 | 17.038 | 136.1 | 75509.9 / 4.12 | - | - | - | - | - |
| `singbox_tun_go_vless_vision` | 121.7 | 63.04 | 101.67 | 16.118 | 136.3 | 70559.9 / 4.41 | - | - | - | - | - |
| `concord_tproxy_vless_vision` | 24.4 | 20.75 | 26.83 | 16.641 | 178.7 | 81826.0 / 3.35 | - | - | - | - | - |
| `concord_tun_system_vless_vision` | 24.9 | 21.95 | 59.76 | 12.723 | 194.2 | 76111.5 / 3.44 | - | - | - | - | - |
| `honk_ss_aead` | 85.5 | 50.04 | 51.07 | 28.385 | 137.5 | 81407.9 / 3.31 | - | - | - | - | - |
| `singbox_ebpf_ss_aead` | 134.7 | 64.86 | 89.07 | 17.461 | 125.1 | 76809.5 / 3.88 | - | - | - | - | - |
| `singbox_tun_go_ss_aead` | 146.3 | 61.86 | 79.37 | 16.93 | 121.1 | 72561.8 / 4.2 | - | - | - | - | - |
| `concord_tproxy_ss_aead` | 22.9 | 19.32 | 22.34 | 26.703 | 149.6 | 83237.4 / 3.41 | - | - | - | - | - |
| `concord_tun_system_ss_aead` | 23.6 | 20.9 | 58.57 | 17.553 | 183.1 | 77666.9 / 3.35 | - | - | - | - | - |
| `honk_ss_2022` | 83.5 | 57.16 | 60.07 | 28.818 | 134.2 | 81985.1 / 3.3 | - | - | - | - | - |
| `singbox_ebpf_ss_2022` | 149.0 | 66.2 | 90.38 | 18.693 | 124.4 | 75633.4 / 3.91 | - | - | - | - | - |
| `singbox_tun_go_ss_2022` | 147.5 | 62.62 | 79.79 | 18.766 | 127.0 | 72303.4 / 4.14 | - | - | - | - | - |
| `concord_tproxy_ss_2022` | 23.2 | 19.17 | 23.09 | 30.595 | 138.7 | 84002.9 / 3.35 | - | - | - | - | - |
| `concord_tun_system_ss_2022` | 23.3 | 20.69 | 58.41 | 17.36 | 183.0 | 76892.1 / 3.39 | - | - | - | - | - |
| `honk_snell_v6` | 87.7 | 42.48 | 50.25 | 21.731 | 147.9 | 63547.2 / 4.22 | - | - | - | - | - |
| `singbox_ebpf_snell_v6` | 147.5 | 66.26 | 87.18 | 15.315 | 177.4 | 58708.5 / 5.28 | - | - | - | - | - |
| `singbox_tun_go_snell_v6` | 133.0 | 62.47 | 77.35 | 15.091 | 177.3 | 55954.5 / 5.47 | - | - | - | - | - |
| `concord_tproxy_snell_v6` | 23.2 | 19.41 | 23.7 | 20.337 | 154.8 | 60001.5 / 4.54 | - | - | - | - | - |
| `concord_tun_system_snell_v6` | 23.8 | 20.79 | 58.23 | 13.94 | 181.7 | 56625.1 / 4.8 | - | - | - | - | - |
| `honk_hy2` | 91.1 | 57.81 | 76.11 | 5.985 | 118.7 | 75953.0 / 3.29 | - | - | - | - | - |
| `singbox_ebpf_hy2` | 152.1 | 68.64 | 116.11 | 3.423 | 125.4 | 66721.5 / 3.91 | - | - | - | - | - |
| `singbox_tun_go_hy2` | 135.8 | 65.37 | 101.61 | 3.452 | 128.2 | 64806.9 / 4.0 | - | - | - | - | - |
| `concord_tproxy_hy2` | 24.7 | 22.07 | 44.02 | 3.384 | 119.1 | 75718.4 / 3.26 | - | - | - | - | - |
| `concord_tun_system_hy2` | 25.1 | 23.27 | 79.3 | 3.016 | 130.1 | 67759.8 / 3.5 | - | - | - | - | - |
| `honk_trojan` | 101.1 | 52.8 | 53.02 | 28.836 | 138.2 | 85401.6 / 3.41 | - | - | - | - | - |
| `singbox_ebpf_trojan` | 162.7 | 66.54 | 108.3 | 17.873 | 123.2 | 77419.7 / 3.98 | - | - | - | - | - |
| `singbox_tun_go_trojan` | 120.1 | 62.49 | 99.4 | 17.301 | 124.9 | 73491.1 / 4.2 | - | - | - | - | - |
| `concord_tproxy_trojan` | 23.6 | 21.04 | 27.41 | 18.387 | 179.8 | 85634.5 / 3.29 | - | - | - | - | - |
| `concord_tun_system_trojan` | 24.5 | 22.01 | 59.27 | 13.505 | 194.8 | 78409.8 / 3.36 | - | - | - | - | - |
| `honk_vmess` | 86.6 | 51.44 | 51.44 | 1.832 | 23.2 | 79284.3 / 3.37 | - | - | - | - | - |
| `singbox_ebpf_vmess` | 148.2 | 65.22 | 105.84 | 16.275 | 117.1 | 75391.4 / 4.0 | - | - | - | - | - |
| `singbox_tun_go_vmess` | 132.2 | 61.74 | 97.59 | 16.19 | 121.3 | 71790.3 / 4.21 | - | - | - | - | - |
| `honk_anytls` | 89.7 | 57.47 | 59.89 | 18.945 | 153.4 | 79235.3 / 3.38 | - | - | - | - | - |
| `singbox_ebpf_anytls` | 148.7 | 65.97 | 93.71 | 18.18 | 142.9 | 70630.9 / 4.36 | - | - | - | - | - |
| `singbox_tun_go_anytls` | 122.7 | 63.97 | 86.01 | 17.373 | 146.8 | 68072.7 / 4.56 | - | - | - | - | - |
| `honk_tuic` | 86.4 | 43.9 | 73.38 | 5.282 | 112.3 | 77758.7 / 3.27 | - | - | - | - | - |
| `singbox_ebpf_tuic` | 135.8 | 68.13 | 116.66 | 3.45 | 125.4 | 67113.8 / 3.87 | - | - | - | - | - |
| `singbox_tun_go_tuic` | 134.2 | 65.16 | 101.48 | 3.499 | 126.7 | 65241.2 / 3.94 | - | - | - | - | - |

## Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go | `concord` TProxy | `concord` TUN sys |
|---|---:|---:|---:|---:|---:|
| **Direct** | 125.95G / 187.3k / 49.9M | 64.19G / 120.2k / 114.2M | 61.69G / 111.7k / 87.7M | 60.95G / 121.5k / 27.8M | 54.69G / 121.3k / 48.2M |
| **VLESS+TLS** | 29.24G / 86.5k / 50.1M | 17.99G / 77.6k / 113.4M | 17.47G / 73.4k / 102.2M | 17.79G / 85.4k / 26.8M | 12.93G / 79.2k / 59.7M |
| **VLESS+Vision** | 24.33G / 81.3k / 54.7M | 17.04G / 75.5k / 112.2M | 16.12G / 70.6k / 101.7M | 16.64G / 81.8k / 26.8M | 12.72G / 76.1k / 59.8M |
| **SS AEAD** | 28.39G / 81.4k / 51.1M | 17.46G / 76.8k / 89.1M | 16.93G / 72.6k / 79.4M | 26.70G / 83.2k / 22.3M | 17.55G / 77.7k / 58.6M |
| **SS-2022** | 28.82G / 82.0k / 60.1M | 18.69G / 75.6k / 90.4M | 18.77G / 72.3k / 79.8M | 30.59G / 84.0k / 23.1M | 17.36G / 76.9k / 58.4M |
| **Snell v6** | 21.73G / 63.5k / 50.2M | 15.31G / 58.7k / 87.2M | 15.09G / 56.0k / 77.3M | 20.34G / 60.0k / 23.7M | 13.94G / 56.6k / 58.2M |
| **Hysteria2** | 5.99G / 76.0k / 76.1M | 3.42G / 66.7k / 116.1M | 3.45G / 64.8k / 101.6M | 3.38G / 75.7k / 44.0M | 3.02G / 67.8k / 79.3M |
| **Trojan+TLS** | 28.84G / 85.4k / 53.0M | 17.87G / 77.4k / 108.3M | 17.30G / 73.5k / 99.4M | 18.39G / 85.6k / 27.4M | 13.51G / 78.4k / 59.3M |
| **VMess** | 1.83G / 79.3k / 51.4M | 16.27G / 75.4k / 105.8M | 16.19G / 71.8k / 97.6M | - | - |
| **AnyTLS** | 18.95G / 79.2k / 59.9M | 18.18G / 70.6k / 93.7M | 17.37G / 68.1k / 86.0M | - | - |
| **TUIC** | 5.28G / 77.8k / 73.4M | 3.45G / 67.1k / 116.7M | 3.50G / 65.2k / 101.5M | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|
| Direct (honk eBPF vs sing-box eBPF socket_assign) | +96.2% (honk better) | +55.9% (honk better) | -56.4% (honk better) |
| Direct (honk eBPF vs sing-box TUN Go stack) | +104.2% (honk better) | +67.8% (honk better) | -43.2% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box eBPF) | +62.6% (honk better) | +11.4% (honk better) | -55.8% (honk better) |
| VLESS+TLS (honk eBPF vs sing-box TUN Go stack) | +67.4% (honk better) | +17.9% (honk better) | -50.9% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box eBPF) | +42.8% (honk better) | +7.7% (honk better) | -51.3% (honk better) |
| VLESS+Vision (honk eBPF vs sing-box TUN Go stack) | +50.9% (honk better) | +15.3% (honk better) | -46.2% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box eBPF) | +62.6% (honk better) | +6.0% (honk better) | -42.7% (honk better) |
| Shadowsocks AEAD (honk eBPF vs sing-box TUN Go stack) | +67.7% (honk better) | +12.2% (honk better) | -35.7% (honk better) |
| Shadowsocks 2022 (honk eBPF vs sing-box eBPF) | +54.2% (honk better) | +8.4% (honk better) | -33.5% (honk better) |
| Shadowsocks 2022 (honk eBPF vs sing-box TUN Go stack) | +53.6% (honk better) | +13.4% (honk better) | -24.7% (honk better) |
| Snell v6 (honk eBPF vs sing-box eBPF) | +41.9% (honk better) | +8.2% (honk better) | -42.4% (honk better) |
| Snell v6 (honk eBPF vs sing-box TUN Go stack) | +44.0% (honk better) | +13.6% (honk better) | -35.0% (honk better) |
| Hysteria2 (honk eBPF vs sing-box eBPF) | +74.8% (honk better) | +13.8% (honk better) | -34.5% (honk better) |
| Hysteria2 (honk eBPF vs sing-box TUN Go stack) | +73.4% (honk better) | +17.2% (honk better) | -25.1% (honk better) |
| Direct (honk eBPF vs concord TProxy) | +106.6% (honk better) | +54.2% (honk better) | +79.3% (concord better) |
| Direct (honk eBPF vs concord TUN system) | +130.3% (honk better) | +54.4% (honk better) | +3.3% (concord better) |
| VLESS+TLS (honk eBPF vs concord TProxy) | +64.4% (honk better) | +1.3% (honk better) | +86.9% (concord better) |
| VLESS+TLS (honk eBPF vs concord TUN system) | +126.1% (honk better) | +9.3% (honk better) | -16.1% (honk better) |
| VLESS+Vision (honk eBPF vs concord TProxy) | +46.2% (honk better) | -0.6% (concord better) | +103.7% (concord better) |
| VLESS+Vision (honk eBPF vs concord TUN system) | +91.2% (honk better) | +6.9% (honk better) | -8.5% (honk better) |
| Shadowsocks AEAD (honk eBPF vs concord TProxy) | +6.3% (honk better) | -2.2% (concord better) | +128.6% (concord better) |
| Shadowsocks AEAD (honk eBPF vs concord TUN system) | +61.7% (honk better) | +4.8% (honk better) | -12.8% (honk better) |
| Shadowsocks 2022 (honk eBPF vs concord TProxy) | -5.8% (concord better) | -2.4% (concord better) | +160.2% (concord better) |
| Shadowsocks 2022 (honk eBPF vs concord TUN system) | +66.0% (honk better) | +6.6% (honk better) | +2.8% (concord better) |
| Snell v6 (honk eBPF vs concord TProxy) | +6.9% (honk better) | +5.9% (honk better) | +112.0% (concord better) |
| Snell v6 (honk eBPF vs concord TUN system) | +55.9% (honk better) | +12.2% (honk better) | -13.7% (honk better) |
| Hysteria2 (honk eBPF vs concord TProxy) | +76.9% (honk better) | +0.3% (honk better) | +72.9% (concord better) |
| Hysteria2 (honk eBPF vs concord TUN system) | +98.4% (honk better) | +12.1% (honk better) | -4.0% (honk better) |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "concord tp direct", "concord tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "concord tp vless", "concord tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "concord tp vision", "concord tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "concord tp ss", "concord tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "concord tp ss2022", "concord tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "concord tp snell6", "concord tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "concord tp hy2", "concord tun hy2", "honk_trojan", "singbox_ebpf_trojan", "singbox_tun_go_trojan", "concord_tproxy_trojan", "concord_tun_system_trojan", "honk_vmess", "singbox_ebpf_vmess", "singbox_tun_go_vmess", "honk_anytls", "singbox_ebpf_anytls", "singbox_tun_go_anytls", "honk_tuic", "singbox_ebpf_tuic", "singbox_tun_go_tuic"]
  y-axis "Gbps" 0 --> 158
  bar [125.948, 64.194, 61.687, 60.951, 54.685, 29.244, 17.988, 17.47, 17.793, 12.933, 24.326, 17.038, 16.118, 16.641, 12.723, 28.385, 17.461, 16.93, 26.703, 17.553, 28.818, 18.693, 18.766, 30.595, 17.36, 21.731, 15.315, 15.091, 20.337, 13.94, 5.985, 3.423, 3.452, 3.384, 3.016, 28.836, 17.873, 17.301, 18.387, 13.505, 1.832, 16.275, 16.19, 18.945, 18.18, 17.373, 5.282, 3.45, 3.499]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "concord tp direct", "concord tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "concord tp vless", "concord tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "concord tp vision", "concord tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "concord tp ss", "concord tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "concord tp ss2022", "concord tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "concord tp snell6", "concord tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "concord tp hy2", "concord tun hy2", "honk_trojan", "singbox_ebpf_trojan", "singbox_tun_go_trojan", "concord_tproxy_trojan", "concord_tun_system_trojan", "honk_vmess", "singbox_ebpf_vmess", "singbox_tun_go_vmess", "honk_anytls", "singbox_ebpf_anytls", "singbox_tun_go_anytls", "honk_tuic", "singbox_ebpf_tuic", "singbox_tun_go_tuic"]
  y-axis "MiB" 0 --> 145
  bar [49.85, 114.22, 87.69, 27.81, 48.25, 50.12, 113.4, 102.16, 26.81, 59.71, 54.66, 112.22, 101.67, 26.83, 59.76, 51.07, 89.07, 79.37, 22.34, 58.57, 60.07, 90.38, 79.79, 23.09, 58.41, 50.25, 87.18, 77.35, 23.7, 58.23, 76.11, 116.11, 101.61, 44.02, 79.3, 53.02, 108.3, 99.4, 27.41, 59.27, 51.44, 105.84, 97.59, 59.89, 93.71, 86.01, 73.38, 116.66, 101.48]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk direct", "sb sock direct", "sb tun direct", "concord tp direct", "concord tun direct", "honk vless", "sb ebpf vless", "sb tun vless", "concord tp vless", "concord tun vless", "honk vision", "sb ebpf vision", "sb tun vision", "concord tp vision", "concord tun vision", "honk ss", "sb ebpf ss", "sb tun ss", "concord tp ss", "concord tun ss", "honk ss2022", "sb ebpf ss2022", "sb tun ss2022", "concord tp ss2022", "concord tun ss2022", "honk snell6", "sb ebpf snell6", "sb tun snell6", "concord tp snell6", "concord tun snell6", "honk hy2", "sb ebpf hy2", "sb tun hy2", "concord tp hy2", "concord tun hy2", "honk_trojan", "singbox_ebpf_trojan", "singbox_tun_go_trojan", "concord_tproxy_trojan", "concord_tun_system_trojan", "honk_vmess", "singbox_ebpf_vmess", "singbox_tun_go_vmess", "honk_anytls", "singbox_ebpf_anytls", "singbox_tun_go_anytls", "honk_tuic", "singbox_ebpf_tuic", "singbox_tun_go_tuic"]
  y-axis "Req/sec" 0 --> 224817
  bar [187348.1, 120173.9, 111682.9, 121533.8, 121306.0, 86499.9, 77617.4, 73365.4, 85389.8, 79176.1, 81347.4, 75509.9, 70559.9, 81826.0, 76111.5, 81407.9, 76809.5, 72561.8, 83237.4, 77666.9, 81985.1, 75633.4, 72303.4, 84002.9, 76892.1, 63547.2, 58708.5, 55954.5, 60001.5, 56625.1, 75953.0, 66721.5, 64806.9, 75718.4, 67759.8, 85401.6, 77419.7, 73491.1, 85634.5, 78409.8, 79284.3, 75391.4, 71790.3, 79235.3, 70630.9, 68072.7, 77758.7, 67113.8, 65241.2]
```

## Kernel Drop Counters (delta per iperf run)

| Scenario | Test | Non-zero counters |
|---|---|---|
| `honk_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2793 |
| `singbox_ebpf_socket_assign_direct` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 396, `ns_proxy.Tcp.RetransSegs` 17 |
| `singbox_ebpf_socket_assign_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 722, `ns_proxy.Tcp.RetransSegs` 6594 |
| `singbox_tun_go_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 24999, `ns_proxy.Tcp.RetransSegs` 17282, `ns_upstream.TcpExt.PruneCalled` 3, `ns_upstream.TcpExt.RcvPruned` 1, `ns_upstream.TcpExt.TCPRcvQDrop` 1 |
| `concord_tproxy_direct` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 96 |
| `concord_tproxy_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 925, `ns_proxy.Tcp.RetransSegs` 21523, `ns_upstream.TcpExt.PruneCalled` 1 |
| `concord_tun_system_direct` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 578 |
| `concord_tun_system_direct` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2, `ns_proxy.Tcp.RetransSegs` 1 |
| `honk_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6931, `ns_proxy.Tcp.RetransSegs` 1125, `ns_upstream.Tcp.RetransSegs` 57 |
| `singbox_ebpf_vless_tls` | `tcp_1stream` | `ns_proxy.Tcp.RetransSegs` 12, `ns_upstream.Tcp.RetransSegs` 422 |
| `singbox_ebpf_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6461, `ns_proxy.Tcp.RetransSegs` 1303, `ns_upstream.Tcp.RetransSegs` 6046 |
| `singbox_tun_go_vless_tls` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 435 |
| `singbox_tun_go_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2919, `ns_proxy.Tcp.RetransSegs` 1420, `ns_upstream.Tcp.RetransSegs` 5216, `ns_upstream.TcpExt.PruneCalled` 30 |
| `concord_tproxy_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4535, `ns_proxy.Tcp.RetransSegs` 182, `ns_upstream.Tcp.RetransSegs` 79 |
| `concord_tun_system_vless_tls` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 1025 |
| `concord_tun_system_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3260, `ns_proxy.Tcp.RetransSegs` 65, `ns_upstream.Tcp.RetransSegs` 23 |
| `honk_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 25 |
| `honk_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7630, `ns_proxy.Tcp.RetransSegs` 563, `ns_upstream.Tcp.RetransSegs` 58 |
| `singbox_ebpf_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 264 |
| `singbox_ebpf_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7536, `ns_proxy.Tcp.RetransSegs` 1499, `ns_upstream.Tcp.RetransSegs` 5920 |
| `singbox_tun_go_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 497 |
| `singbox_tun_go_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2795, `ns_proxy.Tcp.RetransSegs` 1843, `ns_upstream.Tcp.RetransSegs` 3309 |
| `concord_tproxy_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2560, `ns_proxy.Tcp.RetransSegs` 193, `ns_upstream.Tcp.RetransSegs` 18 |
| `concord_tun_system_vless_vision` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 1121, `ns_upstream.Tcp.RetransSegs` 2 |
| `concord_tun_system_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4934, `ns_proxy.Tcp.RetransSegs` 67, `ns_upstream.Tcp.RetransSegs` 71 |
| `honk_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 19 |
| `honk_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6552, `ns_proxy.Tcp.RetransSegs` 1164, `ns_upstream.Tcp.RetransSegs` 22 |
| `singbox_ebpf_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 160 |
| `singbox_ebpf_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3414, `ns_proxy.Tcp.RetransSegs` 1355, `ns_upstream.Tcp.RetransSegs` 6611 |
| `singbox_tun_go_ss_aead` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 15, `ns_upstream.Tcp.RetransSegs` 171 |
| `singbox_tun_go_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 1798, `ns_proxy.Tcp.RetransSegs` 960, `ns_upstream.Tcp.RetransSegs` 6299, `ns_upstream.TcpExt.PruneCalled` 4 |
| `concord_tproxy_ss_aead` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 5, `ns_upstream.Tcp.RetransSegs` 45 |
| `concord_tproxy_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4742, `ns_proxy.Tcp.RetransSegs` 606, `ns_upstream.Tcp.RetransSegs` 45 |
| `concord_tun_system_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 89 |
| `concord_tun_system_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6303, `ns_proxy.Tcp.RetransSegs` 52, `ns_upstream.Tcp.RetransSegs` 20 |
| `honk_ss_2022` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 1 |
| `honk_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6755, `ns_proxy.Tcp.RetransSegs` 711, `ns_upstream.Tcp.RetransSegs` 22 |
| `singbox_ebpf_ss_2022` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 169 |
| `singbox_ebpf_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6149, `ns_proxy.Tcp.RetransSegs` 1482, `ns_upstream.Tcp.RetransSegs` 3191, `ns_upstream.TcpExt.PruneCalled` 2 |
| `singbox_tun_go_ss_2022` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 150, `ns_upstream.Tcp.RetransSegs` 234 |
| `singbox_tun_go_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3684, `ns_proxy.Tcp.RetransSegs` 1628, `ns_upstream.Tcp.RetransSegs` 3819 |
| `concord_tproxy_ss_2022` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 50 |
| `concord_tproxy_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5998, `ns_proxy.Tcp.RetransSegs` 1088, `ns_upstream.Tcp.RetransSegs` 41 |
| `concord_tun_system_ss_2022` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 203, `ns_upstream.Tcp.RetransSegs` 18 |
| `concord_tun_system_ss_2022` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4005, `ns_proxy.Tcp.RetransSegs` 102, `ns_upstream.Tcp.RetransSegs` 34 |
| `honk_snell_v6` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 21 |
| `honk_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6095, `ns_proxy.Tcp.RetransSegs` 1496, `ns_upstream.Tcp.RetransSegs` 16 |
| `singbox_ebpf_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5665, `ns_proxy.Tcp.RetransSegs` 349, `ns_upstream.Tcp.RetransSegs` 60 |
| `singbox_tun_go_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3825, `ns_proxy.Tcp.RetransSegs` 340, `ns_upstream.Tcp.RetransSegs` 64 |
| `concord_tproxy_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4318, `ns_proxy.Tcp.RetransSegs` 896, `ns_upstream.Tcp.RetransSegs` 37 |
| `concord_tun_system_snell_v6` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 128 |
| `concord_tun_system_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5860, `ns_proxy.Tcp.RetransSegs` 131, `ns_upstream.Tcp.RetransSegs` 58 |
| `honk_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 365, `ns_upstream.Tcp.RetransSegs` 3 |
| `honk_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4923 |
| `singbox_ebpf_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 14 |
| `singbox_tun_go_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 12 |
| `concord_tproxy_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 500, `ns_upstream.Tcp.RetransSegs` 11 |
| `concord_tproxy_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 1569 |
| `concord_tun_system_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 1615, `ns_upstream.Tcp.RetransSegs` 28 |
| `concord_tun_system_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 16 |
| `honk_trojan` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7000, `ns_proxy.Tcp.RetransSegs` 1846, `ns_upstream.Tcp.RetransSegs` 16 |
| `singbox_ebpf_trojan` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 316 |
| `singbox_ebpf_trojan` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7215, `ns_proxy.Tcp.RetransSegs` 1993, `ns_upstream.Tcp.RetransSegs` 6861, `ns_upstream.TcpExt.PruneCalled` 5 |
| `singbox_tun_go_trojan` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 39, `ns_upstream.Tcp.RetransSegs` 434 |
| `singbox_tun_go_trojan` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3148, `ns_proxy.Tcp.RetransSegs` 1270, `ns_upstream.Tcp.RetransSegs` 4820 |
| `concord_tproxy_trojan` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 13 |
| `concord_tproxy_trojan` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3774, `ns_proxy.Tcp.RetransSegs` 183, `ns_upstream.Tcp.RetransSegs` 25 |
| `concord_tun_system_trojan` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 759 |
| `concord_tun_system_trojan` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3439, `ns_proxy.Tcp.RetransSegs` 57, `ns_upstream.Tcp.RetransSegs` 16 |
| `honk_vmess` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 43 |
| `honk_vmess` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 1088, `ns_proxy.Tcp.RetransSegs` 187, `ns_upstream.Tcp.RetransSegs` 204 |
| `singbox_ebpf_vmess` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 360 |
| `singbox_ebpf_vmess` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7349, `ns_proxy.Tcp.RetransSegs` 956, `ns_upstream.Tcp.RetransSegs` 6832, `ns_upstream.TcpExt.PruneCalled` 15 |
| `singbox_tun_go_vmess` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 282 |
| `singbox_tun_go_vmess` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 3357, `ns_proxy.Tcp.RetransSegs` 1046, `ns_upstream.Tcp.RetransSegs` 7070, `ns_upstream.TcpExt.PruneCalled` 3 |
| `honk_anytls` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 6 |
| `honk_anytls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 8514, `ns_proxy.Tcp.RetransSegs` 938, `ns_upstream.Tcp.RetransSegs` 75 |
| `singbox_ebpf_anytls` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 10 |
| `singbox_ebpf_anytls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7421, `ns_proxy.Tcp.RetransSegs` 2205, `ns_upstream.Tcp.RetransSegs` 393 |
| `singbox_tun_go_anytls` | `tcp_1stream` | `ns_proxy.Tcp.RetransSegs` 12 |
| `singbox_tun_go_anytls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 2971, `ns_proxy.Tcp.RetransSegs` 1871, `ns_upstream.Tcp.RetransSegs` 339 |
| `honk_tuic` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 646, `ns_upstream.Tcp.RetransSegs` 248 |
| `honk_tuic` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5397 |
| `singbox_ebpf_tuic` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 8 |
| `singbox_tun_go_tuic` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 14 |
