# honk vs sing-box Benchmark Comparison

- **honk-core binary**: `26.64 MiB` | **sing-box binary**: `84.78 MiB` (`sing-box version testing-ebpf-56352b9`)
- **Kernel**: `7.0.0-1018-aws` | **Workload**: `12s` per stage, `128` HTTP conns, `1000` hold conns
- **Upstream Mode**: `honk server vs shoes (honk eBPF client)`

## Overview Matrix

| Scenario | Cold Start (ms) | Idle RSS (MiB) | Peak HWM (MiB) | TCP 8-stream (Gbps) | TCP 8s DL (Gbps) | TCP CPU% | HTTP KeepAlive (RPS / P99 ms) | HTTP CPS (RPS) | UDP 64B (PPS / P99 ms) | UDP CPU% | DNS QPS (P99 ms) | Post-12s RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `honk_vless_tls` | 94.0 | 49.21 | 52.79 | 22.944 | 25.195 | 114.3 | 82530.9 / 3.37 | 2914.2 | - | - | - | - |
| `honk_shoes_vless_tls` | 103.8 | 54.38 | 54.38 | 22.899 | 26.655 | 111.5 | 86248.3 / 3.51 | 2586.4 | - | - | - | - |
| `honk_vless_vision` | 87.0 | 40.91 | 60.52 | 19.987 | 20.191 | 131.9 | 78398.7 / 3.47 | 2898.7 | - | - | - | - |
| `honk_shoes_vless_vision` | 89.3 | 48.99 | 61.18 | 21.651 | 21.822 | 142.7 | 82753.8 / 3.34 | 2573.5 | - | - | - | - |
| `honk_ss_aead` | 85.7 | 47.44 | 49.5 | 23.069 | 21.294 | 144.3 | 85178.9 / 3.27 | 3187.1 | - | - | - | - |
| `honk_shoes_ss_aead` | 86.4 | 54.28 | 54.28 | 25.382 | 19.617 | 141.6 | 86964.8 / 3.26 | 3154.0 | - | - | - | - |
| `honk_snell_v6` | 98.8 | 47.3 | 50.4 | 21.679 | 14.666 | 164.6 | 63555.3 / 4.25 | 3366.8 | - | - | - | - |
| `honk_shoes_snell_v6` | 103.1 | 55.16 | 55.16 | 21.133 | 13.038 | 153.6 | 60704.9 / 4.34 | 1542.3 | - | - | - | - |
| `honk_hy2` | 87.4 | 49.11 | 72.25 | 3.101 | 5.376 | 120.5 | 76173.3 / 3.33 | 14256.7 | - | - | - | - |
| `honk_shoes_hy2` | 90.8 | 47.3 | 54.55 | 3.322 | 5.521 | 125.0 | 77691.5 / 3.25 | 14094.8 | - | - | - | - |

## Protocol Summary (`TCP 8s / HTTP RPS / Peak HWM`)

| Protocol | `honk` eBPF | `sing-box` eBPF | `sing-box` TUN Go |
|---|---:|---:|---:|
| **Direct** | - | - | - |
| **VLESS+TLS** | 22.94G / 82.5k / 52.8M | - | - |
| **VLESS+Vision** | 19.99G / 78.4k / 60.5M | - | - |
| **SS AEAD** | 23.07G / 85.2k / 49.5M | - | - |
| **SS-2022** | - | - | - |
| **Snell v6** | 21.68G / 63.6k / 50.4M | - | - |
| **Hysteria2** | 3.10G / 76.2k / 72.2M | - | - |

## Pairwise Delta (`honk` vs `sing-box`)

| Comparison | TCP 8-stream Δ | HTTP RPS Δ | Peak HWM Δ |
|---|---:|---:|---:|

## Server 1v1 Comparison (`honk` server vs `shoes`, `honk` eBPF client)

| Protocol | `honk` Up (Gbps) | `shoes` Up (Gbps) | Up Δ | `honk` Down (Gbps) | `shoes` Down (Gbps) | Down Δ | `honk` KA (RPS) | `shoes` KA (RPS) | KA Δ | `honk` CPS (RPS) | `shoes` CPS (RPS) | CPS Δ |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **VLESS+TLS** | 22.944 | 22.899 | +0.2% | 25.195 | 26.655 | -5.5% | 82530.9 | 86248.3 | -4.3% | 2914.2 | 2586.4 | +12.7% |
| **VLESS+Vision** | 19.987 | 21.651 | -7.7% | 20.191 | 21.822 | -7.5% | 78398.7 | 82753.8 | -5.3% | 2898.7 | 2573.5 | +12.6% |
| **SS AEAD** | 23.069 | 25.382 | -9.1% | 21.294 | 19.617 | +8.5% | 85178.9 | 86964.8 | -2.1% | 3187.1 | 3154.0 | +1.0% |
| **Snell v6** | 21.679 | 21.133 | +2.6% | 14.666 | 13.038 | +12.5% | 63555.3 | 60704.9 | +4.7% | 3366.8 | 1542.3 | +118.3% |
| **Hysteria2** | 3.101 | 3.322 | -6.7% | 5.376 | 5.521 | -2.6% | 76173.3 | 77691.5 | -2.0% | 14256.7 | 14094.8 | +1.1% |

## Visual Charts

```mermaid
xychart-beta horizontal
  title "8-Stream TCP Throughput (Gbps, higher is better)"
  x-axis ["honk vless", "shoes vless", "honk vision", "shoes vision", "honk ss", "shoes ss", "honk snell6", "shoes snell6", "honk hy2", "shoes hy2"]
  y-axis "Gbps" 0 --> 32
  bar [22.944, 22.899, 19.987, 21.651, 23.069, 25.382, 21.679, 21.133, 3.101, 3.322]
```

```mermaid
xychart-beta horizontal
  title "Peak Physical Memory VmHWM (MiB, lower is better)"
  x-axis ["honk vless", "shoes vless", "honk vision", "shoes vision", "honk ss", "shoes ss", "honk snell6", "shoes snell6", "honk hy2", "shoes hy2"]
  y-axis "MiB" 0 --> 100
  bar [52.79, 54.38, 60.52, 61.18, 49.5, 54.28, 50.4, 55.16, 72.25, 54.55]
```

```mermaid
xychart-beta horizontal
  title "HTTP Keep-Alive Throughput (Req/sec, higher is better)"
  x-axis ["honk vless", "shoes vless", "honk vision", "shoes vision", "honk ss", "shoes ss", "honk snell6", "shoes snell6", "honk hy2", "shoes hy2"]
  y-axis "Req/sec" 0 --> 104357
  bar [82530.9, 86248.3, 78398.7, 82753.8, 85178.9, 86964.8, 63555.3, 60704.9, 76173.3, 77691.5]
```
