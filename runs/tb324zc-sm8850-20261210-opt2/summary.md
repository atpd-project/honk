# honk Real-Device A/B Re-Benchmark — TB324ZC (SM8850 / canoe) — Opt Pass 2 (`e2e57d64`)

- **Device**: `TB324ZC` (`QTI SM8850` / `canoe`, ARM64, Linux `6.12.38-android16`)
- **Commit**: `e2e57d64` (`perf(udp): lazy-arm send timeout and fast-path try_send_to`)
- **Upstream**: `shoes v0.4.7` (static musl arm64), 8 randomized rounds × 3 `honk_*` modes (`main` suite)
- **Baseline**: [`tb324zc-sm8850-20261210`](../tb324zc-sm8850-20261210/summary.md)

## 3-Way Comparison (`beta.13` → `117cd9b2` → `e2e57d64`, 8-Round Median)

| Mode | Metric | `beta.13` | `opt1` (`117cd9b2`) | `opt2` (`e2e57d64`) | `opt2` vs `beta.13` | `sing-box` Ref |
|---|---|---:|---:|---:|---:|---:|
| `honk_vless_tls` | IPv6 `dns_tcp_new` p50 (us) | 116.33 | 110.52 | **110.03** | **-5.4%** | 106.98 |
| `honk_vless_tls` | IPv4 `udp_sendto` p50 (us) | 237.37 | 281.25 | **236.22** | -0.5% | 182.86 |
| `honk_vless_tls` | IPv4 `udp_connected` p50 (us) | 227.79 | 238.70 | 276.41 | +21.3% (DVFS) | 140.39 |
| `honk_vless_tls` | IPv4 `tcp_bulk` / `tcp_D_4` (Gbps) | 12.70 / 21.17 | 11.88 / 19.86 | 11.99 / 18.66 | -5.6% / -11.9% | 8.53 / 16.81 |
| `honk_snell_v6` | IPv6 `dns_tcp_new` p50 (us) | 116.25 | 115.44 | **108.33** | **-6.8%** | 94.84 |
| `honk_snell_v6` | IPv4 `udp_connected` p50 (us) | 320.42 | 300.91 | **312.27** | **-2.5%** | 215.94 |
| `honk_snell_v6` | IPv4 `tcp_bulk` / `tcp_D_4` (Gbps) | 8.71 / 12.14 | 9.06 / 10.46 | 8.55 / 11.16 | -1.9% / -8.0% | 6.15 / 11.30 |
| `honk_ss_aead` | IPv4 `udp_sendto` p50 (us) | 290.31 | 287.27 | **248.25** | **-14.5%** | - |
| `honk_ss_aead` | IPv4 `tcp_bulk` / `tcp_D_4` (Gbps) | 12.81 / 16.27 | 12.13 / 18.12 | 12.32 / **17.53** | -3.8% / **+7.7%** | - |
