# Linux Gateway UDP Benchmark: `honk (NFQUEUE 320)` vs `sing-box (eBPF socket_assign)`

- **Kernel**: `7.0.0-1020-azure` | **Topology**: `nfq_lan -> gateway (p_lan0/p_wan0) -> nfq_wan (shoes)`
- **Ambiguous LAN UDP routing**: every scenario includes a `domain` rule before target/fallback so every new LAN UDP flow traverses real gateway routing.

| Protocol | Engine / Mode | First-Pkt Delivery (200) | First-Pkt P50 / P99 | Ambiguous UDP CPS (8w) | 64B Steady Echo (PPS / P99) | 1200B UDP Bandwidth (rx / loss) | Bulk CPU% | Peak HWM / RSS |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| **direct** | **honk** NFQ ON (`320`) | 100.0% (200/200) | 0.258 / 0.353 ms | 13424.7 /s (P99 1.457 ms) | 21646 PPS / 0.434 ms | **3.15 Gbps** (5.09%) | 0.1% | 59.5 / 46.3 MiB |
| **direct** | **honk** NFQ OFF | 0.0% (0/200) | 0.0 / 0.0 ms | 0.0 /s (P99 0.0 ms) | 0 PPS / 0.0 ms | **1.02 Gbps** (58.87%) | 81.1% | 58.5 / 41.3 MiB |
| **direct** | **sing-box** eBPF (`socket_assign`) | 100.0% (200/200) | 0.388 / 3.817 ms | 3097.9 /s (P99 2.534 ms) | 14664 PPS / 1.093 ms | **985.4 Mbps** (70.55%) | 49.5% | 107.2 / 94.8 MiB |
| **ss_aead** | **honk** NFQ ON (`320`) | 100.0% (200/200) | 0.505 / 6.023 ms | 2581.9 /s (P99 4.694 ms) | 13628 PPS / 1.203 ms | **384.1 Mbps** (81.08%) | 68.4% | 57.9 / 43.2 MiB |
| **ss_aead** | **honk** NFQ OFF | 100.0% (200/200) | 0.948 / 1.197 ms | 2293.5 /s (P99 4.694 ms) | 14137 PPS / 1.076 ms | **392.3 Mbps** (80.87%) | 63.5% | 58.5 / 39.7 MiB |
| **ss_aead** | **sing-box** eBPF (`socket_assign`) | 100.0% (200/200) | 0.981 / 5.593 ms | 2177.7 /s (P99 5.526 ms) | 11838 PPS / 1.378 ms | **348.0 Mbps** (84.56%) | 58.6% | 93.1 / 91.2 MiB |
| **hy2** | **honk** NFQ ON (`320`) | 100.0% (200/200) | 0.503 / 0.643 ms | 5199.8 /s (P99 3.562 ms) | 10816 PPS / 1.391 ms | **326.7 Mbps** (88.51%) | 51.3% | 57.2 / 50.1 MiB |
| **hy2** | **honk** NFQ OFF | 100.0% (200/200) | 0.587 / 1.559 ms | 5279.4 /s (P99 3.462 ms) | 10894 PPS / 1.412 ms | **331.9 Mbps** (88.37%) | 51.2% | 58.8 / 50.4 MiB |
| **hy2** | **sing-box** eBPF (`socket_assign`) | 100.0% (200/200) | 0.57 / 0.854 ms | 3612.0 /s (P99 3.028 ms) | 9686 PPS / 1.54 ms | **116.6 Mbps** (95.43%) | 55.1% | 93.9 / 93.6 MiB |
