## Unified `honk` Functional E2E & Stress Benchmark

### 1. Functional Interop & Fallback Matrix

| Test Case | Status | Details |
| :--- | :---: | :--- |
| `mixed-http` | **PASS** | 64 KiB SHA-256 verified |
| `mixed-socks5` | **PASS** | 64 KiB SHA-256 verified |
| `ss-aes256` | **PASS** | 64 KiB SHA-256 verified |
| `ss-chacha20` | **PASS** | 64 KiB SHA-256 verified |
| `ss-2022` | **PASS** | 64 KiB SHA-256 verified |
| `ss-2022-multi` | **PASS** | 64 KiB SHA-256 verified |
| `vless-plain` | **PASS** | 64 KiB SHA-256 verified |
| `vless-tls-vision` | **PASS** | 64 KiB SHA-256 verified |
| `vless-reality-vision` | **PASS** | 64 KiB SHA-256 verified |
| `trojan-tls` | **PASS** | 64 KiB SHA-256 verified |
| `hysteria2` | **PASS** | 64 KiB SHA-256 verified |
| `snell-v6` | **PASS** | 64 KiB SHA-256 verified |
| `mixed-udp` | **PASS** | SOCKS5 UDP echo verified |
| `ss-aes256-udp` | **PASS** | SOCKS5 UDP echo verified |
| `ss-2022-udp` | **PASS** | SOCKS5 UDP echo verified |
| `vless-plain-udp` | **PASS** | SOCKS5 UDP echo verified |
| `trojan-tls-udp` | **PASS** | SOCKS5 UDP echo verified |
| `hysteria2-udp` | **PASS** | SOCKS5 UDP echo verified |
| `routing-block` | **PASS** | domain(suffix: blocked.invalid) rejected |
| `vless-reality-fallback` | **PASS** | unauthorized TLS spliced to fallback_dest |
| `shadowtls-v3-fallback` | **PASS** | unauthorized TLS spliced to handshake_dest |

### 2. End-to-End Speed Comparison (`honk↔honk` vs `sing-box↔sing-box`)

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **648.6 MB/s** | 552.8 MB/s | +17.3% | **851.0 MB/s** | 827.6 MB/s | +2.8% | 4.59 / 4.21 ms |
| `ss-chacha20` | **499.4 MB/s** | 463.1 MB/s | +7.8% | **674.4 MB/s** | 634.5 MB/s | +6.3% | 3.99 / 4.69 ms |
| `ss-2022` | **664.8 MB/s** | 612.0 MB/s | +8.6% | **811.4 MB/s** | 817.6 MB/s | -0.8% | 3.24 / 5.43 ms |
| `ss-2022-multi` | **631.2 MB/s** | 669.5 MB/s | -5.7% | **874.4 MB/s** | 888.3 MB/s | -1.6% | 4.16 / 4.73 ms |
| `vless-plain` | **655.5 MB/s** | 748.2 MB/s | -12.4% | **1070.6 MB/s** | 954.9 MB/s | +12.1% | 3.39 / 4.66 ms |
| `vless-tls-vision` | **631.7 MB/s** | 556.7 MB/s | +13.5% | **792.3 MB/s** | 746.5 MB/s | +6.1% | 4.69 / 9.33 ms |
| `vless-reality-vision` | **637.8 MB/s** | - | - | **857.0 MB/s** | - | - | 5.67 / - ms |
| `trojan-tls` | **664.8 MB/s** | 589.7 MB/s | +12.7% | **839.2 MB/s** | 811.4 MB/s | +3.4% | 5.89 / 9.68 ms |
| `hysteria2` | **388.2 MB/s** | 346.4 MB/s | +12.1% | **416.2 MB/s** | 366.0 MB/s | +13.7% | 4.29 / 5.07 ms |
| `snell-v6` | **578.8 MB/s** | 537.5 MB/s | +7.7% | **810.5 MB/s** | 743.9 MB/s | +8.9% | 4.18 / 4.41 ms |
