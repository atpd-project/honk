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
| `ss-aes256` | **484.1 MB/s** | 355.9 MB/s | +36.0% | **685.1 MB/s** | 578.4 MB/s | +18.5% | 6.04 / 6.73 ms |
| `ss-chacha20` | **470.7 MB/s** | 347.0 MB/s | +35.6% | **580.4 MB/s** | 537.5 MB/s | +8.0% | 4.80 / 5.87 ms |
| `ss-2022` | **540.2 MB/s** | 514.8 MB/s | +4.9% | **723.2 MB/s** | 694.2 MB/s | +4.2% | 4.03 / 4.34 ms |
| `ss-2022-multi` | **552.2 MB/s** | 565.3 MB/s | -2.3% | **794.3 MB/s** | 723.5 MB/s | +9.8% | 5.38 / 6.02 ms |
| `vless-plain` | **564.5 MB/s** | 711.2 MB/s | -20.6% | **719.1 MB/s** | 852.2 MB/s | -15.6% | 4.68 / 5.54 ms |
| `vless-tls-vision` | **514.9 MB/s** | 381.9 MB/s | +34.8% | **686.3 MB/s** | 575.1 MB/s | +19.3% | 4.99 / 11.70 ms |
| `vless-reality-vision` | **472.0 MB/s** | - | - | **681.1 MB/s** | - | - | 9.68 / - ms |
| `trojan-tls` | **517.0 MB/s** | 430.0 MB/s | +20.2% | **657.6 MB/s** | 605.4 MB/s | +8.6% | 5.82 / 9.72 ms |
| `hysteria2` | **267.5 MB/s** | 268.1 MB/s | -0.2% | **300.0 MB/s** | 287.8 MB/s | +4.2% | 5.63 / 6.56 ms |
| `snell-v6` | **408.6 MB/s** | 319.7 MB/s | +27.8% | **668.0 MB/s** | 529.7 MB/s | +26.1% | 5.60 / 7.29 ms |
