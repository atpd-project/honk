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
| `ss-aes256` | **451.5 MB/s** | 275.2 MB/s | +64.0% | **517.6 MB/s** | 520.4 MB/s | -0.5% | 6.81 / 6.95 ms |
| `ss-chacha20` | **418.9 MB/s** | 290.7 MB/s | +44.1% | **513.4 MB/s** | 429.5 MB/s | +19.5% | 6.83 / 5.92 ms |
| `ss-2022` | **476.5 MB/s** | 439.0 MB/s | +8.5% | **564.2 MB/s** | 554.8 MB/s | +1.7% | 6.97 / 8.84 ms |
| `ss-2022-multi` | **463.1 MB/s** | 452.2 MB/s | +2.4% | **603.8 MB/s** | 659.1 MB/s | -8.4% | 5.79 / 7.53 ms |
| `vless-plain` | **481.4 MB/s** | 605.0 MB/s | -20.4% | **680.5 MB/s** | 725.1 MB/s | -6.2% | 5.57 / 8.15 ms |
| `vless-tls-vision` | **444.8 MB/s** | 319.3 MB/s | +39.3% | **588.1 MB/s** | 481.7 MB/s | +22.1% | 7.90 / 14.46 ms |
| `vless-reality-vision` | **398.1 MB/s** | - | - | **585.1 MB/s** | - | - | 9.66 / - ms |
| `trojan-tls` | **412.1 MB/s** | 315.1 MB/s | +30.8% | **631.6 MB/s** | 496.8 MB/s | +27.1% | 9.52 / 14.13 ms |
| `hysteria2` | **203.1 MB/s** | 202.0 MB/s | +0.5% | **235.9 MB/s** | 225.8 MB/s | +4.5% | 6.20 / 7.36 ms |
| `snell-v6` | **328.3 MB/s** | 261.6 MB/s | +25.5% | **563.7 MB/s** | 463.9 MB/s | +21.5% | 7.06 / 8.36 ms |
