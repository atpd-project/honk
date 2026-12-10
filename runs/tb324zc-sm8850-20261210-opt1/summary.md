# honk Real-Device A/B Re-Benchmark — TB324ZC (SM8850 / canoe) — Opt Pass 1 (`117cd9b2`)

- **Device**: `TB324ZC` (`QTI SM8850` / `canoe`, ARM64, Linux `6.12.38-android16`)
- **Commit**: `117cd9b2` (`perf(core): coalesce TCP DNS framing writes and throttle UDP reply timer`)
- **Upstream**: `shoes v0.4.7` (static musl arm64), 8 randomized rounds × 3 `honk_*` modes (`main` suite)
- **Baseline**: [`tb324zc-sm8850-20261210`](../tb324zc-sm8850-20261210/summary.md) (`0.1.0-beta.13` + `81e3da39`)

## Before vs After (8-Round Median)

| Mode | Metric | Before (`beta.13`) | After (`117cd9b2`) | Delta | `sing-box` Ref |
|---|---|---:|---:|---:|---:|
| `honk_vless_tls` | IPv6 `dns_tcp_new` p50 (us) | 116.33 | **110.52** | **-5.0%** | 106.98 |
| `honk_vless_tls` | IPv4 `dns_tcp_new` p50 (us) | 112.66 | 119.22 | +5.8% | 108.75 |
| `honk_vless_tls` | IPv4 `udp_connected` p50 (us) | 227.79 | 238.70 | +4.8% | 140.39 |
| `honk_vless_tls` | IPv4 `tcp_bulk` (Gbps) | 12.70 | 11.88 | -6.5% | 8.53 |
| `honk_snell_v6` | IPv4 `udp_connected` p50 (us) | 320.42 | **300.91** | **-6.1%** | 215.94 |
| `honk_snell_v6` | IPv4 `udp_sendto` p50 (us) | 319.58 | **283.33** | **-11.3%** | 260.03 |
| `honk_snell_v6` | IPv4 `tcp_bulk` (Gbps) | 8.71 | **9.06** | **+4.0%** | 6.15 |
| `honk_ss_aead` | IPv4 `dns_tcp_new` p50 (us) | 113.20 | **106.51** | **-5.9%** | - |
| `honk_ss_aead` | IPv6 `dns_tcp_new` p50 (us) | 115.29 | **108.78** | **-5.6%** | - |
| `honk_ss_aead` | IPv4 `dns_udp_new` p50 (us) | 67.03 | **60.26** | **-10.1%** | - |
| `honk_ss_aead` | IPv4 `tcp_D_4` (Gbps) | 16.27 | **18.12** | **+11.3%** | - |
