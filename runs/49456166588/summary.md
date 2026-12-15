# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `26.67 MiB` | **sing-box binary**: `84.78 MiB` (`sing-box version testing-ebpf-56352b9`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns
- **Upstream Mode**: `honk server vs shoes (honk eBPF client)`

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | TCP 8s DL (Gbps) | TCP CPU% | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | UDP CPU% | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_vless_tls` | 92.6 | 56.3 | 56.43 | 25.655 | 23.353 | 140.3 | 85827.1 / 3.53 | 2505.2 | - | - | - | - |
| `honk_shoes_vless_tls` | 108.0 | 56.79 | 56.79 | 21.18 | 23.61 | 113.4 | 82680.0 / 3.55 | 2559.5 | - | - | - | - |
| `honk_vless_vision` | 106.7 | 50.6 | 61.62 | 23.076 | 20.536 | 163.8 | 82069.0 / 3.44 | 2475.1 | - | - | - | - |
| `honk_shoes_vless_vision` | 93.6 | 48.98 | 64.12 | 19.639 | 19.884 | 142.7 | 81427.8 / 3.52 | 2497.8 | - | - | - | - |
| `honk_ss_aead` | 97.7 | 46.42 | 50.59 | 21.607 | 19.474 | 145.2 | 82783.8 / 3.38 | 3118.3 | - | - | - | - |
| `honk_shoes_ss_aead` | 90.5 | 46.28 | 49.72 | 23.598 | 18.712 | 143.4 | 85123.5 / 3.25 | 3091.8 | - | - | - | - |
| `honk_snell_v6` | 89.2 | 54.84 | 55.03 | 20.854 | 14.751 | 164.0 | 63793.4 / 4.19 | 2888.7 | - | - | - | - |
| `honk_shoes_snell_v6` | 106.4 | 47.4 | 49.9 | 20.31 | 12.777 | 153.4 | 60830.1 / 4.4 | 1532.8 | - | - | - | - |
| `honk_hy2` | 92.0 | 48.21 | 62.14 | 5.859 | 6.489 | 134.6 | 77524.6 / 3.47 | 15253.1 | - | - | - | - |
| `honk_shoes_hy2` | 86.8 | 54.69 | 56.33 | 6.146 | 5.863 | 124.8 | 79657.4 / 3.31 | 14609.4 | - | - | - | - |

## Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go |
|---|---:|---:|---:|
| **Direct** | - | - | - |
| **VLESS+TLS** | 25.66G / 85.8k / 56.4M | - | - |
| **VLESS+Vision** | 23.08G / 82.1k / 61.6M | - | - |
| **SS AEAD** | 21.61G / 82.8k / 50.6M | - | - |
| **SS-2022** | - | - | - |
| **Snell v6** | 20.85G / 63.8k / 55.0M | - | - |
| **Hysteria2** | 5.86G / 77.5k / 62.1M | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|

## Server 1v1 Comparison (`honk` server vs `shoes`, `honk` eBPF client)

| Protocol | `honk` Up (Gbps) | `shoes` Up (Gbps) | Up Δ | `honk` Down (Gbps) | `shoes` Down (Gbps) | Down Δ | `honk` KA (RPS) | `shoes` KA (RPS) | KA Δ | `honk` CPS (RPS) | `shoes` CPS (RPS) | CPS Δ |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **VLESS+TLS** | 25.655 | 21.180 | +21.1% | 23.353 | 23.610 | -1.1% | 85827.1 | 82680.0 | +3.8% | 2505.2 | 2559.5 | -2.1% |
| **VLESS+Vision** | 23.076 | 19.639 | +17.5% | 20.536 | 19.884 | +3.3% | 82069.0 | 81427.8 | +0.8% | 2475.1 | 2497.8 | -0.9% |
| **SS AEAD** | 21.607 | 23.598 | -8.4% | 19.474 | 18.712 | +4.1% | 82783.8 | 85123.5 | -2.7% | 3118.3 | 3091.8 | +0.9% |
| **Snell v6** | 20.854 | 20.310 | +2.7% | 14.751 | 12.777 | +15.4% | 63793.4 | 60830.1 | +4.9% | 2888.7 | 1532.8 | +88.5% |
| **Hysteria2** | 5.859 | 6.146 | -4.7% | 6.489 | 5.863 | +10.7% | 77524.6 | 79657.4 | -2.7% | 15253.1 | 14609.4 | +4.4% |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk vless", "shoes vless", "honk vision", "shoes vision", "honk ss", "shoes ss", "honk snell6", "shoes snell6", "honk hy2", "shoes hy2"]
  y-axis "Gbps" 0 --> 33
  bar [25.655, 21.18, 23.076, 19.639, 21.607, 23.598, 20.854, 20.31, 5.859, 6.146]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk vless", "shoes vless", "honk vision", "shoes vision", "honk ss", "shoes ss", "honk snell6", "shoes snell6", "honk hy2", "shoes hy2"]
  y-axis "MiB" 0 --> 100
  bar [56.43, 56.79, 61.62, 64.12, 50.59, 49.72, 55.03, 49.9, 62.14, 56.33]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk vless", "shoes vless", "honk vision", "shoes vision", "honk ss", "shoes ss", "honk snell6", "shoes snell6", "honk hy2", "shoes hy2"]
  y-axis "Req/sec" 0 --> 102992
  bar [85827.1, 82680.0, 82069.0, 81427.8, 82783.8, 85123.5, 63793.4, 60830.1, 77524.6, 79657.4]
```

## Kernel Drop Counters (delta per iperf run)

| Scenario | Test | Non-zero counters |
|---|---|---|
| `honk_vless_tls` | `tcp_1stream` | `ns_upstream.TcpExt.PruneCalled` 3 |
| `honk_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6427, `ns_proxy.Tcp.RetransSegs` 1897, `ns_upstream.Tcp.RetransSegs` 41 |
| `honk_vless_tls` | `tcp_8stream_dl` | `ns_client.Tcp.RetransSegs` 21, `ns_upstream.Tcp.RetransSegs` 21954 |
| `honk_shoes_vless_tls` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 3, `ns_upstream.Tcp.RetransSegs` 17 |
| `honk_shoes_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 8378, `ns_proxy.Tcp.RetransSegs` 1173, `ns_upstream.Tcp.RetransSegs` 14 |
| `honk_shoes_vless_tls` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 30862, `ns_upstream.TcpExt.PruneCalled` 1 |
| `honk_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 13 |
| `honk_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7543, `ns_proxy.Tcp.RetransSegs` 464, `ns_upstream.Tcp.RetransSegs` 70 |
| `honk_vless_vision` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 15123 |
| `honk_shoes_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 33 |
| `honk_shoes_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7661, `ns_proxy.Tcp.RetransSegs` 894, `ns_upstream.Tcp.RetransSegs` 25 |
| `honk_shoes_vless_vision` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 15286 |
| `honk_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 2 |
| `honk_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5621, `ns_proxy.Tcp.RetransSegs` 663, `ns_upstream.Tcp.RetransSegs` 3 |
| `honk_ss_aead` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 15197 |
| `honk_shoes_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 9569, `ns_proxy.Tcp.RetransSegs` 1590, `ns_upstream.Tcp.RetransSegs` 13 |
| `honk_shoes_ss_aead` | `tcp_8stream_dl` | `ns_client.Tcp.RetransSegs` 21, `ns_upstream.Tcp.RetransSegs` 4449 |
| `honk_snell_v6` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 3 |
| `honk_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5592, `ns_proxy.Tcp.RetransSegs` 1209, `ns_upstream.Tcp.RetransSegs` 15 |
| `honk_snell_v6` | `tcp_8stream_dl` | `ns_client.Tcp.RetransSegs` 7, `ns_upstream.Tcp.RetransSegs` 7365 |
| `honk_shoes_snell_v6` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 2, `ns_upstream.Tcp.RetransSegs` 29 |
| `honk_shoes_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6189, `ns_proxy.Tcp.RetransSegs` 1127, `ns_upstream.Tcp.RetransSegs` 10 |
| `honk_shoes_snell_v6` | `tcp_8stream_dl` | `ns_client.Tcp.RetransSegs` 21, `ns_upstream.Tcp.RetransSegs` 8481 |
| `honk_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 117, `ns_upstream.Tcp.RetransSegs` 7 |
| `honk_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6164 |
| `honk_hy2` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 2827 |
| `honk_shoes_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 55 |
| `honk_shoes_hy2` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 1384 |
