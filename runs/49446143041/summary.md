# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `37.04 MiB` | **sing-box binary**: `84.78 MiB` (`sing-box version testing-ebpf-56352b9`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns
- **Upstream Mode**: `honk server vs shoes (honk eBPF client)`

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | TCP 8s DL (Gbps) | TCP CPU% | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | UDP CPU% | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_hy2` | 102.3 | 53.79 | 76.89 | 3.711 | 5.152 | 108.8 | 77440.0 / 3.31 | 14113.6 | - | - | - | - |
| `honk_shoes_hy2` | 103.6 | 53.81 | 60.27 | 3.351 | 5.725 | 123.1 | 78981.8 / 3.27 | 14907.2 | - | - | - | - |

## Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go |
|---|---:|---:|---:|
| **Direct** | - | - | - |
| **VLESS+TLS** | - | - | - |
| **VLESS+Vision** | - | - | - |
| **SS AEAD** | - | - | - |
| **SS-2022** | - | - | - |
| **Snell v6** | - | - | - |
| **Hysteria2** | 3.71G / 77.4k / 76.9M | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|

## Server 1v1 Comparison (`honk` server vs `shoes`, `honk` eBPF client)

| Protocol | `honk` Up (Gbps) | `shoes` Up (Gbps) | Up Δ | `honk` Down (Gbps) | `shoes` Down (Gbps) | Down Δ | `honk` KA (RPS) | `shoes` KA (RPS) | KA Δ | `honk` CPS (RPS) | `shoes` CPS (RPS) | CPS Δ |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Hysteria2** | 3.711 | 3.351 | +10.7% | 5.152 | 5.725 | -10.0% | 77440.0 | 78981.8 | -2.0% | 14113.6 | 14907.2 | -5.3% |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk hy2", "shoes hy2"]
  y-axis "Gbps" 0 --> 5
  bar [3.711, 3.351]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk hy2", "shoes hy2"]
  y-axis "MiB" 0 --> 100
  bar [76.89, 60.27]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk hy2", "shoes hy2"]
  y-axis "Req/sec" 0 --> 94778
  bar [77440.0, 78981.8]
```

## Kernel Drop Counters (delta per iperf run)

| Scenario | Test | Non-zero counters |
|---|---|---|
| `honk_hy2` | `tcp_1stream` | `ns_client.Tcp.RetransSegs` 51, `ns_upstream.Tcp.RetransSegs` 7 |
| `honk_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 4554 |
| `honk_hy2` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 1078 |
| `honk_shoes_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 56 |
| `honk_shoes_hy2` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 1484 |
