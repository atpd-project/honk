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
| `ss-aes256` | **449.9 MB/s** | 269.7 MB/s | +66.8% | **532.6 MB/s** | 461.2 MB/s | +15.5% | 6.89 / 7.19 ms |
| `ss-chacha20` | **419.0 MB/s** | 280.9 MB/s | +49.2% | **482.5 MB/s** | 464.1 MB/s | +4.0% | 6.05 / 7.05 ms |
| `ss-2022` | **440.6 MB/s** | 443.6 MB/s | -0.7% | **577.9 MB/s** | 575.7 MB/s | +0.4% | 6.40 / 5.45 ms |
| `ss-2022-multi` | **448.7 MB/s** | 467.5 MB/s | -4.0% | **558.9 MB/s** | 583.7 MB/s | -4.2% | 6.77 / 7.53 ms |
| `vless-plain` | **486.7 MB/s** | 586.2 MB/s | -17.0% | **602.5 MB/s** | 640.8 MB/s | -6.0% | 7.05 / 7.30 ms |
| `vless-tls-vision` | **349.1 MB/s** | 320.7 MB/s | +8.9% | **499.8 MB/s** | 471.3 MB/s | +6.0% | 6.13 / 11.35 ms |
| `vless-reality-vision` | **291.9 MB/s** | - | - | **501.0 MB/s** | - | - | 9.85 / - ms |
| `trojan-tls` | **391.0 MB/s** | 339.5 MB/s | +15.2% | **600.3 MB/s** | 465.3 MB/s | +29.0% | 8.11 / 9.78 ms |
| `hysteria2` | **194.8 MB/s** | 196.0 MB/s | -0.6% | **225.3 MB/s** | 211.9 MB/s | +6.3% | 7.17 / 7.41 ms |
| `snell-v6` | **302.3 MB/s** | 251.8 MB/s | +20.0% | **563.4 MB/s** | 424.7 MB/s | +32.6% | 8.49 / 6.17 ms |
