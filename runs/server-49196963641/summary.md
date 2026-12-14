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
| `ss-aes256` | **618.8 MB/s** | 607.0 MB/s | +1.9% | **772.8 MB/s** | 752.8 MB/s | +2.7% | 3.72 / 4.74 ms |
| `ss-chacha20` | **537.8 MB/s** | 452.0 MB/s | +19.0% | **701.0 MB/s** | 709.6 MB/s | -1.2% | 4.10 / 4.83 ms |
| `ss-2022` | **636.8 MB/s** | 686.2 MB/s | -7.2% | **839.4 MB/s** | 826.3 MB/s | +1.6% | 3.64 / 4.70 ms |
| `ss-2022-multi` | **649.2 MB/s** | 681.4 MB/s | -4.7% | **922.0 MB/s** | 835.9 MB/s | +10.3% | 3.83 / 4.39 ms |
| `vless-plain` | **666.8 MB/s** | 775.6 MB/s | -14.0% | **981.7 MB/s** | 994.7 MB/s | -1.3% | 3.95 / 5.06 ms |
| `vless-tls-vision` | **621.6 MB/s** | 576.8 MB/s | +7.8% | **866.6 MB/s** | 771.3 MB/s | +12.4% | 4.43 / 10.29 ms |
| `vless-reality-vision` | **660.2 MB/s** | - | - | **788.6 MB/s** | - | - | 5.58 / - ms |
| `trojan-tls` | **706.2 MB/s** | 619.7 MB/s | +14.0% | **854.0 MB/s** | 795.5 MB/s | +7.4% | 5.53 / 7.87 ms |
| `hysteria2` | **390.2 MB/s** | 348.8 MB/s | +11.9% | **454.8 MB/s** | 371.8 MB/s | +22.3% | 4.49 / 5.04 ms |
| `snell-v6` | **602.2 MB/s** | 549.3 MB/s | +9.6% | **868.6 MB/s** | 721.7 MB/s | +20.4% | 5.05 / 4.28 ms |
