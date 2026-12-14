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
| `ss-aes256` | **447.5 MB/s** | 277.5 MB/s | +61.2% | **577.1 MB/s** | 524.8 MB/s | +10.0% | 5.35 / 8.18 ms |
| `ss-chacha20` | **426.9 MB/s** | 292.1 MB/s | +46.2% | **504.9 MB/s** | 445.4 MB/s | +13.3% | 5.94 / 6.43 ms |
| `ss-2022` | **496.7 MB/s** | 422.6 MB/s | +17.5% | **607.6 MB/s** | 597.8 MB/s | +1.6% | 6.37 / 6.93 ms |
| `ss-2022-multi` | **470.7 MB/s** | 445.2 MB/s | +5.7% | **684.4 MB/s** | 647.0 MB/s | +5.8% | 7.61 / 7.34 ms |
| `vless-plain` | **491.7 MB/s** | 631.1 MB/s | -22.1% | **663.5 MB/s** | 738.5 MB/s | -10.2% | 7.11 / 7.57 ms |
| `vless-tls-vision` | **356.8 MB/s** | 324.9 MB/s | +9.8% | **571.8 MB/s** | 490.8 MB/s | +16.5% | 8.14 / 10.37 ms |
| `vless-reality-vision` | **385.0 MB/s** | - | - | **562.7 MB/s** | - | - | 9.41 / - ms |
| `trojan-tls` | **403.0 MB/s** | 316.8 MB/s | +27.2% | **641.7 MB/s** | 502.8 MB/s | +27.6% | 8.95 / 11.87 ms |
| `hysteria2` | **194.4 MB/s** | 205.2 MB/s | -5.3% | **192.4 MB/s** | 218.6 MB/s | -12.0% | 6.38 / 6.65 ms |
| `snell-v6` | **352.2 MB/s** | 261.4 MB/s | +34.8% | **554.9 MB/s** | 470.2 MB/s | +18.0% | 8.20 / 6.41 ms |
