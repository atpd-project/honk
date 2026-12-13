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
| `ss-aes256` | **690.8 MB/s** | 614.2 MB/s | +12.5% | **910.7 MB/s** | 834.9 MB/s | +9.1% | 4.00 / 5.18 ms |
| `ss-chacha20` | **519.3 MB/s** | 481.2 MB/s | +7.9% | **736.4 MB/s** | 729.6 MB/s | +0.9% | 3.31 / 5.13 ms |
| `ss-2022` | **697.5 MB/s** | 652.4 MB/s | +6.9% | **864.0 MB/s** | 760.2 MB/s | +13.7% | 3.56 / 4.38 ms |
| `ss-2022-multi` | **660.1 MB/s** | 684.7 MB/s | -3.6% | **878.1 MB/s** | 951.9 MB/s | -7.7% | 4.16 / 5.70 ms |
| `vless-plain` | **919.1 MB/s** | 811.1 MB/s | +13.3% | **1029.9 MB/s** | 1029.6 MB/s | +0.0% | 4.27 / 4.23 ms |
| `vless-tls-vision` | **705.6 MB/s** | 595.7 MB/s | +18.4% | **943.9 MB/s** | 787.5 MB/s | +19.9% | 8.27 / 9.01 ms |
| `vless-reality-vision` | **670.1 MB/s** | - | - | **903.0 MB/s** | - | - | 7.48 / - ms |
| `trojan-tls` | **724.4 MB/s** | 623.5 MB/s | +16.2% | **896.9 MB/s** | 847.5 MB/s | +5.8% | 6.20 / 7.08 ms |
| `hysteria2` | **366.8 MB/s** | 373.1 MB/s | -1.7% | **568.4 MB/s** | 365.8 MB/s | +55.4% | 7.92 / 4.85 ms |
