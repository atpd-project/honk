# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `26.67 MiB` | **sing-box binary**: `84.78 MiB` (`sing-box version testing-ebpf-56352b9`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns
- **Upstream Mode**: `honk server vs shoes (honk eBPF client)`

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | TCP 8s DL (Gbps) | TCP CPU% | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | UDP CPU% | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_hy2` | 105.5 | 53.37 | 58.16 | 3.788 | 4.899 | 110.9 | 76970.3 / 3.32 | 13725.6 | - | - | - | - |
| `honk_shoes_hy2` | 107.5 | 48.47 | 57.69 | 4.244 | 5.841 | 125.1 | 79002.8 / 3.26 | 14093.8 | - | - | - | - |

## Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go |
|---|---:|---:|---:|
| **Direct** | - | - | - |
| **VLESS+TLS** | - | - | - |
| **VLESS+Vision** | - | - | - |
| **SS AEAD** | - | - | - |
| **SS-2022** | - | - | - |
| **Snell v6** | - | - | - |
| **Hysteria2** | 3.79G / 77.0k / 58.2M | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|

## Server 1v1 Comparison (`honk` server vs `shoes`, `honk` eBPF client)

| Protocol | `honk` Up (Gbps) | `shoes` Up (Gbps) | Up Δ | `honk` Down (Gbps) | `shoes` Down (Gbps) | Down Δ | `honk` KA (RPS) | `shoes` KA (RPS) | KA Δ | `honk` CPS (RPS) | `shoes` CPS (RPS) | CPS Δ |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Hysteria2** | 3.788 | 4.244 | -10.7% | 4.899 | 5.841 | -16.1% | 76970.3 | 79002.8 | -2.6% | 13725.6 | 14093.8 | -2.6% |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk hy2", "shoes hy2"]
  y-axis "Gbps" 0 --> 6
  bar [3.788, 4.244]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk hy2", "shoes hy2"]
  y-axis "MiB" 0 --> 100
  bar [58.16, 57.69]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk hy2", "shoes hy2"]
  y-axis "Req/sec" 0 --> 94803
  bar [76970.3, 79002.8]
```

## Kernel Drop Counters (delta per iperf run)

| Scenario | Test | Non-zero counters |
|---|---|---|
| `honk_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 65 |
| `honk_hy2` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 837 |
| `honk_shoes_hy2` | `tcp_8stream` | `ns_client.Tcp.RetransSegs` 90 |
| `honk_shoes_hy2` | `tcp_8stream_dl` | `ns_upstream.Tcp.RetransSegs` 1489 |
