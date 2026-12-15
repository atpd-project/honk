# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `26.67 MiB` | **sing-box binary**: `84.78 MiB` (`sing-box version testing-ebpf-56352b9`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns
- **Upstream Mode**: `honk server vs shoes (honk eBPF client)`

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | TCP 8s DL (Gbps) | TCP CPU% | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | UDP CPU% | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_vless_tls` | 85.7 | 41.62 | 53.55 | 27.591 | 24.671 | 141.7 | 87873.7 / 3.37 | 2795.3 | - | - | - | - |
| `honk_shoes_vless_tls` | 104.3 | 42.69 | 50.16 | 22.589 | 25.634 | 109.0 | 86505.4 / 3.38 | 2589.1 | - | - | - | - |
| `honk_vless_vision` | 92.1 | 48.85 | 58.86 | 24.261 | 21.204 | 164.7 | 83914.3 / 3.34 | 2618.6 | - | - | - | - |
| `honk_shoes_vless_vision` | 97.5 | 48.98 | 63.51 | 20.285 | 20.15 | 140.3 | 83019.4 / 3.43 | 2552.7 | - | - | - | - |
| `honk_ss_aead` | 87.9 | 46.52 | 49.82 | 22.319 | 20.988 | 145.2 | 84589.1 / 3.31 | 3137.7 | - | - | - | - |
| `honk_shoes_ss_aead` | 86.4 | 53.32 | 53.7 | 23.983 | 18.679 | 141.2 | 86868.8 / 3.24 | 3149.5 | - | - | - | - |
| `honk_snell_v6` | 88.8 | 41.32 | 50.07 | 20.795 | 14.948 | 163.5 | 64695.8 / 4.16 | 3351.0 | - | - | - | - |
| `honk_shoes_snell_v6` | 90.0 | 53.8 | 54.23 | 21.316 | 13.121 | 153.5 | 62185.0 / 4.26 | 1508.3 | - | - | - | - |
| `honk_hy2` | 87.2 | 48.9 | 68.93 | 3.663 | 4.988 | 108.9 | 77298.3 / 3.29 | 13555.6 | - | - | - | - |
| `honk_shoes_hy2` | 89.4 | 47.3 | 57.03 | 3.943 | 5.732 | 125.0 | 79666.1 / 3.24 | 14517.9 | - | - | - | - |

## Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go |
|---|---:|---:|---:|
| **Direct** | - | - | - |
| **VLESS+TLS** | 27.59G / 87.9k / 53.5M | - | - |
| **VLESS+Vision** | 24.26G / 83.9k / 58.9M | - | - |
| **SS AEAD** | 22.32G / 84.6k / 49.8M | - | - |
| **SS-2022** | - | - | - |
| **Snell v6** | 20.80G / 64.7k / 50.1M | - | - |
| **Hysteria2** | 3.66G / 77.3k / 68.9M | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|

## Server 1v1 Comparison (`honk` server vs `shoes`, `honk` eBPF client)

| Protocol | `honk` Up (Gbps) | `shoes` Up (Gbps) | Up Δ | `honk` Down (Gbps) | `shoes` Down (Gbps) | Down Δ | `honk` KA (RPS) | `shoes` KA (RPS) | KA Δ | `honk` CPS (RPS) | `shoes` CPS (RPS) | CPS Δ |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **VLESS+TLS** | 27.591 | 22.589 | +22.1% | 24.671 | 25.634 | -3.8% | 87873.7 | 86505.4 | +1.6% | 2795.3 | 2589.1 | +8.0% |
| **VLESS+Vision** | 24.261 | 20.285 | +19.6% | 21.204 | 20.150 | +5.2% | 83914.3 | 83019.4 | +1.1% | 2618.6 | 2552.7 | +2.6% |
| **SS AEAD** | 22.319 | 23.983 | -6.9% | 20.988 | 18.679 | +12.4% | 84589.1 | 86868.8 | -2.6% | 3137.7 | 3149.5 | -0.4% |
| **Snell v6** | 20.795 | 21.316 | -2.4% | 14.948 | 13.121 | +13.9% | 64695.8 | 62185.0 | +4.0% | 3351.0 | 1508.3 | +122.2% |
| **Hysteria2** | 3.663 | 3.943 | -7.1% | 4.988 | 5.732 | -13.0% | 77298.3 | 79666.1 | -3.0% | 13555.6 | 14517.9 | -6.6% |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk vless", "shoes vless", "honk vision", "shoes vision", "honk ss", "shoes ss", "honk snell6", "shoes snell6", "honk hy2", "shoes hy2"]
  y-axis "Gbps" 0 --> 35
  bar [27.591, 22.589, 24.261, 20.285, 22.319, 23.983, 20.795, 21.316, 3.663, 3.943]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk vless", "shoes vless", "honk vision", "shoes vision", "honk ss", "shoes ss", "honk snell6", "shoes snell6", "honk hy2", "shoes hy2"]
  y-axis "MiB" 0 --> 100
  bar [53.55, 50.16, 58.86, 63.51, 49.82, 53.7, 50.07, 54.23, 68.93, 57.03]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk vless", "shoes vless", "honk vision", "shoes vision", "honk ss", "shoes ss", "honk snell6", "shoes snell6", "honk hy2", "shoes hy2"]
  y-axis "Req/sec" 0 --> 105448
  bar [87873.7, 86505.4, 83914.3, 83019.4, 84589.1, 86868.8, 64695.8, 62185.0, 77298.3, 79666.1]
```

## Kernel Drop Counters (delta per iperf run)

| Scenario | Test | Non-zero counters |
|---|---|---|
| `honk_vless_tls` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 2, `ns_upstream.TcpExt.PruneCalled` 1 |
| `honk_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7121, `ns_proxy.Tcp.RetransSegs` 1213, `ns_upstream.Tcp.RetransSegs` 124 |
| `honk_vless_tls` | `tcp_8stream_dl` | `ns_client.Tcp.RetransSegs` 28, `ns_upstream.Tcp.RetransSegs` 23846 |
| `honk_shoes_vless_tls` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 4, `ns_upstream.Tcp.RetransSegs` 23 |
| `honk_shoes_vless_tls` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 9492, `ns_proxy.Tcp.RetransSegs` 910, `ns_upstream.Tcp.RetransSegs` 4 |
| `honk_shoes_vless_tls` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 39111 |
| `honk_vless_vision` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 67 |
| `honk_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 7718, `ns_proxy.Tcp.RetransSegs` 619, `ns_upstream.Tcp.RetransSegs` 329 |
| `honk_vless_vision` | `tcp_8stream_dl` | `ns_client.Tcp.RetransSegs` 7, `ns_upstream.Tcp.RetransSegs` 15079 |
| `honk_shoes_vless_vision` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 1 |
| `honk_shoes_vless_vision` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6904, `ns_proxy.Tcp.RetransSegs` 1128, `ns_upstream.Tcp.RetransSegs` 20 |
| `honk_shoes_vless_vision` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 18616 |
| `honk_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 5727, `ns_proxy.Tcp.RetransSegs` 691, `ns_upstream.Tcp.RetransSegs` 4 |
| `honk_ss_aead` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 12591 |
| `honk_shoes_ss_aead` | `tcp_1stream` | `ns_upstream.Tcp.RetransSegs` 118 |
| `honk_shoes_ss_aead` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 9399, `ns_proxy.Tcp.RetransSegs` 1106, `ns_upstream.Tcp.RetransSegs` 143 |
| `honk_shoes_ss_aead` | `tcp_8stream_dl` | `ns_client.Tcp.RetransSegs` 49, `ns_upstream.Tcp.RetransSegs` 3047 |
| `honk_snell_v6` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 7, `ns_upstream.Tcp.RetransSegs` 42 |
| `honk_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6786, `ns_proxy.Tcp.RetransSegs` 1055, `ns_upstream.Tcp.RetransSegs` 14, `ns_upstream.TcpExt.PruneCalled` 1 |
| `honk_snell_v6` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 9068 |
| `honk_shoes_snell_v6` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 1, `ns_upstream.Tcp.RetransSegs` 24 |
| `honk_shoes_snell_v6` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 6471, `ns_proxy.Tcp.RetransSegs` 1124, `ns_upstream.Tcp.RetransSegs` 14 |
| `honk_shoes_snell_v6` | `tcp_8stream_dl` | `ns_client.Tcp.RetransSegs` 21, `ns_proxy.TcpExt.PruneCalled` 9, `ns_upstream.Tcp.RetransSegs` 11056 |
| `honk_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 45 |
| `honk_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4991 |
| `honk_hy2` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 1050 |
| `honk_shoes_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 69 |
| `honk_shoes_hy2` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 1351 |
