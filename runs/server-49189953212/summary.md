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
| `ss-aes256` | **621.1 MB/s** | 565.6 MB/s | +9.8% | **808.2 MB/s** | 768.4 MB/s | +5.2% | 4.22 / 4.41 ms |
| `ss-chacha20` | **546.8 MB/s** | 515.7 MB/s | +6.0% | **672.2 MB/s** | 680.5 MB/s | -1.2% | 3.51 / 4.61 ms |
| `ss-2022` | **624.9 MB/s** | 634.6 MB/s | -1.5% | **748.6 MB/s** | 866.0 MB/s | -13.6% | 3.72 / 4.30 ms |
| `ss-2022-multi` | **625.9 MB/s** | 645.7 MB/s | -3.1% | **807.4 MB/s** | 820.9 MB/s | -1.6% | 3.86 / 5.03 ms |
| `vless-plain` | **861.7 MB/s** | 784.8 MB/s | +9.8% | **974.4 MB/s** | 977.7 MB/s | -0.3% | 3.80 / 4.03 ms |
| `vless-tls-vision` | **652.0 MB/s** | 587.7 MB/s | +10.9% | **822.4 MB/s** | 751.1 MB/s | +9.5% | 5.48 / 6.18 ms |
| `vless-reality-vision` | **641.7 MB/s** | - | - | **868.4 MB/s** | - | - | 7.64 / - ms |
| `trojan-tls` | **662.7 MB/s** | 630.2 MB/s | +5.2% | **811.7 MB/s** | 806.2 MB/s | +0.7% | 4.58 / 8.94 ms |
| `hysteria2` | **381.4 MB/s** | 347.6 MB/s | +9.7% | **424.8 MB/s** | 373.0 MB/s | +13.9% | 4.00 / 6.38 ms |
| `snell-v6` | **603.0 MB/s** | 523.2 MB/s | +15.3% | **854.4 MB/s** | 732.2 MB/s | +16.7% | 4.44 / 3.88 ms |
