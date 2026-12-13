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
| `ss-aes256` | **545.4 MB/s** | 389.1 MB/s | +40.2% | **653.0 MB/s** | 629.9 MB/s | +3.7% | 5.94 / 6.35 ms |
| `ss-chacha20` | **413.4 MB/s** | 336.9 MB/s | +22.7% | **553.7 MB/s** | 533.8 MB/s | +3.7% | 5.52 / 7.00 ms |
| `ss-2022` | **556.0 MB/s** | 531.4 MB/s | +4.6% | **679.2 MB/s** | 672.1 MB/s | +1.1% | 5.26 / 7.19 ms |
| `ss-2022-multi` | **587.8 MB/s** | 511.3 MB/s | +15.0% | **681.5 MB/s** | 708.6 MB/s | -3.8% | 6.12 / 5.70 ms |
| `vless-plain` | **647.7 MB/s** | 653.6 MB/s | -0.9% | **730.3 MB/s** | 858.0 MB/s | -14.9% | 5.14 / 4.76 ms |
| `vless-tls-vision` | **448.8 MB/s** | 435.8 MB/s | +3.0% | **675.3 MB/s** | 594.6 MB/s | +13.6% | 7.25 / 10.36 ms |
| `vless-reality-vision` | **481.5 MB/s** | - | - | **648.7 MB/s** | - | - | 7.32 / - ms |
| `trojan-tls` | **547.9 MB/s** | 437.3 MB/s | +25.3% | **729.7 MB/s** | 606.9 MB/s | +20.2% | 7.46 / 9.63 ms |
| `hysteria2` | **239.6 MB/s** | 262.7 MB/s | -8.8% | **423.4 MB/s** | 292.6 MB/s | +44.7% | 11.55 / 6.27 ms |
