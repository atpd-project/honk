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
| `ss-aes256` | **593.8 MB/s** | 359.2 MB/s | +65.3% | **717.6 MB/s** | 623.0 MB/s | +15.2% | 4.00 / 6.21 ms |
| `ss-chacha20` | **489.2 MB/s** | 365.1 MB/s | +34.0% | **607.5 MB/s** | 547.7 MB/s | +10.9% | 5.53 / 6.00 ms |
| `ss-2022` | **596.0 MB/s** | 554.3 MB/s | +7.5% | **708.0 MB/s** | 737.2 MB/s | -4.0% | 4.01 / 5.99 ms |
| `ss-2022-multi` | **615.8 MB/s** | 561.8 MB/s | +9.6% | **705.5 MB/s** | 728.3 MB/s | -3.1% | 4.73 / 5.21 ms |
| `vless-plain` | **825.2 MB/s** | 772.8 MB/s | +6.8% | **879.0 MB/s** | 812.5 MB/s | +8.2% | 3.72 / 6.24 ms |
| `vless-tls-vision` | **442.1 MB/s** | 413.6 MB/s | +6.9% | **714.2 MB/s** | 613.4 MB/s | +16.4% | 7.31 / 8.09 ms |
| `vless-reality-vision` | **428.9 MB/s** | - | - | **737.3 MB/s** | - | - | 6.73 / - ms |
| `trojan-tls` | **503.2 MB/s** | 431.9 MB/s | +16.5% | **717.9 MB/s** | 650.1 MB/s | +10.4% | 5.58 / 10.81 ms |
| `hysteria2` | **319.2 MB/s** | 283.3 MB/s | +12.7% | **323.3 MB/s** | 303.1 MB/s | +6.7% | 5.47 / 5.51 ms |
