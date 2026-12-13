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
| `ss-aes256` | **473.1 MB/s** | 277.7 MB/s | +70.3% | **566.7 MB/s** | 479.2 MB/s | +18.3% | 6.27 / 7.42 ms |
| `ss-chacha20` | **412.0 MB/s** | 270.8 MB/s | +52.1% | **496.4 MB/s** | 439.1 MB/s | +13.1% | 6.08 / 6.70 ms |
| `ss-2022` | **494.2 MB/s** | 428.8 MB/s | +15.2% | **594.7 MB/s** | 571.0 MB/s | +4.2% | 6.25 / 7.77 ms |
| `ss-2022-multi` | **457.7 MB/s** | 413.2 MB/s | +10.8% | **603.0 MB/s** | 566.7 MB/s | +6.4% | 6.53 / 7.31 ms |
| `vless-plain` | **483.0 MB/s** | 588.8 MB/s | -18.0% | **634.9 MB/s** | 652.4 MB/s | -2.7% | 6.79 / 7.19 ms |
| `vless-tls-vision` | **361.6 MB/s** | 321.7 MB/s | +12.4% | **516.8 MB/s** | 465.6 MB/s | +11.0% | 10.35 / 14.90 ms |
| `vless-reality-vision` | **349.2 MB/s** | - | - | **509.2 MB/s** | - | - | 8.90 / - ms |
| `trojan-tls` | **390.5 MB/s** | 331.1 MB/s | +17.9% | **585.0 MB/s** | 502.3 MB/s | +16.5% | 9.76 / 15.65 ms |
| `hysteria2` | **192.9 MB/s** | 213.4 MB/s | -9.6% | **334.5 MB/s** | 233.5 MB/s | +43.3% | 11.42 / 9.31 ms |
