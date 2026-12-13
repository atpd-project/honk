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
| `ss-aes256` | **705.3 MB/s** | 450.4 MB/s | +56.6% | **840.9 MB/s** | 733.1 MB/s | +14.7% | 2.90 / 5.23 ms |
| `ss-chacha20` | **582.8 MB/s** | 431.8 MB/s | +35.0% | **716.3 MB/s** | 687.0 MB/s | +4.3% | 3.89 / 4.43 ms |
| `ss-2022` | **661.4 MB/s** | 645.7 MB/s | +2.4% | **818.5 MB/s** | 797.9 MB/s | +2.6% | 3.71 / 4.91 ms |
| `ss-2022-multi` | **713.2 MB/s** | 639.7 MB/s | +11.5% | **900.2 MB/s** | 817.6 MB/s | +10.1% | 4.01 / 4.84 ms |
| `vless-plain` | **695.4 MB/s** | 880.7 MB/s | -21.0% | **870.7 MB/s** | 959.4 MB/s | -9.2% | 4.29 / 3.70 ms |
| `vless-tls-vision` | **591.3 MB/s** | 519.2 MB/s | +13.9% | **851.1 MB/s** | 732.6 MB/s | +16.2% | 7.31 / 9.40 ms |
| `vless-reality-vision` | **564.5 MB/s** | - | - | **809.2 MB/s** | - | - | 7.14 / - ms |
| `trojan-tls` | **610.7 MB/s** | 526.1 MB/s | +16.1% | **854.5 MB/s** | 740.9 MB/s | +15.3% | 5.71 / 8.99 ms |
| `hysteria2` | **334.5 MB/s** | 339.8 MB/s | -1.6% | **333.8 MB/s** | 350.0 MB/s | -4.6% | 4.61 / 5.87 ms |
