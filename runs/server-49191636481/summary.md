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
| `ss-aes256` | **528.6 MB/s** | 369.7 MB/s | +43.0% | **684.0 MB/s** | 587.2 MB/s | +16.5% | 4.54 / 4.87 ms |
| `ss-chacha20` | **484.2 MB/s** | 331.9 MB/s | +45.9% | **612.6 MB/s** | 544.4 MB/s | +12.5% | 4.90 / 4.62 ms |
| `ss-2022` | **533.1 MB/s** | 544.5 MB/s | -2.1% | **635.8 MB/s** | 634.6 MB/s | +0.2% | 4.43 / 5.97 ms |
| `ss-2022-multi` | **587.0 MB/s** | 481.5 MB/s | +21.9% | **647.5 MB/s** | 700.4 MB/s | -7.6% | 4.34 / 4.58 ms |
| `vless-plain` | **740.1 MB/s** | 686.1 MB/s | +7.9% | **708.0 MB/s** | 759.5 MB/s | -6.8% | 3.76 / 6.01 ms |
| `vless-tls-vision` | **433.0 MB/s** | 396.5 MB/s | +9.2% | **614.9 MB/s** | 593.5 MB/s | +3.6% | 8.50 / 13.00 ms |
| `vless-reality-vision` | **463.9 MB/s** | - | - | **651.9 MB/s** | - | - | 7.89 / - ms |
| `trojan-tls` | **466.9 MB/s** | 429.3 MB/s | +8.8% | **719.0 MB/s** | 582.0 MB/s | +23.5% | 7.31 / 8.36 ms |
| `hysteria2` | **260.2 MB/s** | 266.4 MB/s | -2.3% | **300.0 MB/s** | 282.9 MB/s | +6.1% | 5.33 / 5.84 ms |
| `snell-v6` | **389.3 MB/s** | 331.0 MB/s | +17.6% | **651.0 MB/s** | 544.3 MB/s | +19.6% | 5.55 / 4.93 ms |
