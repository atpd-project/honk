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
| `ss-aes256` | **466.0 MB/s** | 294.2 MB/s | +58.4% | **525.7 MB/s** | 491.6 MB/s | +7.0% | 6.94 / 9.14 ms |
| `ss-chacha20` | **427.1 MB/s** | 287.3 MB/s | +48.7% | **563.6 MB/s** | 490.1 MB/s | +15.0% | 7.57 / 8.95 ms |
| `ss-2022` | **478.4 MB/s** | 428.1 MB/s | +11.8% | **649.3 MB/s** | 558.1 MB/s | +16.3% | 5.86 / 6.85 ms |
| `ss-2022-multi` | **473.5 MB/s** | 446.2 MB/s | +6.1% | **640.9 MB/s** | 598.0 MB/s | +7.2% | 6.03 / 6.33 ms |
| `vless-plain` | **496.2 MB/s** | 623.7 MB/s | -20.4% | **687.1 MB/s** | 704.1 MB/s | -2.4% | 5.33 / 7.18 ms |
| `vless-tls-vision` | **315.0 MB/s** | 326.5 MB/s | -3.5% | **592.3 MB/s** | 476.5 MB/s | +24.3% | 10.37 / 13.12 ms |
| `vless-reality-vision` | **319.7 MB/s** | - | - | **597.3 MB/s** | - | - | 11.72 / - ms |
| `trojan-tls` | **471.0 MB/s** | 337.2 MB/s | +39.7% | **599.3 MB/s** | 478.5 MB/s | +25.2% | 7.36 / 16.80 ms |
| `hysteria2` | **195.8 MB/s** | 201.7 MB/s | -2.9% | **221.0 MB/s** | 212.2 MB/s | +4.2% | 6.12 / 5.57 ms |
| `snell-v6` | **315.4 MB/s** | 250.5 MB/s | +25.9% | **559.1 MB/s** | 450.2 MB/s | +24.2% | 6.59 / 7.86 ms |
