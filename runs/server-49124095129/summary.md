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
| `ss-aes256` | **587.6 MB/s** | 357.6 MB/s | +64.3% | **651.1 MB/s** | 620.0 MB/s | +5.0% | 4.92 / 5.39 ms |
| `ss-chacha20` | **504.8 MB/s** | 349.5 MB/s | +44.5% | **578.4 MB/s** | 516.1 MB/s | +12.1% | 4.89 / 4.88 ms |
| `ss-2022` | **602.1 MB/s** | 518.8 MB/s | +16.1% | **780.6 MB/s** | 708.3 MB/s | +10.2% | 4.83 / 7.21 ms |
| `ss-2022-multi` | **586.7 MB/s** | 557.3 MB/s | +5.3% | **746.6 MB/s** | 684.5 MB/s | +9.1% | 5.34 / 5.57 ms |
| `vless-plain` | **598.6 MB/s** | 722.0 MB/s | -17.1% | **820.3 MB/s** | 885.7 MB/s | -7.4% | 5.01 / 5.92 ms |
| `vless-tls-vision` | **464.6 MB/s** | 413.7 MB/s | +12.3% | **650.8 MB/s** | 557.2 MB/s | +16.8% | 7.35 / 10.89 ms |
| `vless-reality-vision` | **462.1 MB/s** | - | - | **653.9 MB/s** | - | - | 6.74 / - ms |
| `trojan-tls` | **502.6 MB/s** | 405.7 MB/s | +23.9% | **719.4 MB/s** | 626.9 MB/s | +14.8% | 7.38 / 11.33 ms |
| `hysteria2` | **250.4 MB/s** | 269.2 MB/s | -7.0% | **430.4 MB/s** | 251.0 MB/s | +71.5% | 12.27 / 6.96 ms |
