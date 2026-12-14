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
| `ss-aes256` | **470.3 MB/s** | 263.5 MB/s | +78.5% | **542.7 MB/s** | 510.8 MB/s | +6.2% | 6.67 / 6.07 ms |
| `ss-chacha20` | **402.2 MB/s** | 293.5 MB/s | +37.0% | **448.4 MB/s** | 465.1 MB/s | -3.6% | 7.10 / 6.60 ms |
| `ss-2022` | **405.7 MB/s** | 431.7 MB/s | -6.0% | **566.3 MB/s** | 580.4 MB/s | -2.4% | 6.29 / 6.94 ms |
| `ss-2022-multi` | **447.2 MB/s** | 428.6 MB/s | +4.3% | **663.9 MB/s** | 641.8 MB/s | +3.4% | 7.60 / 6.79 ms |
| `vless-plain` | **477.4 MB/s** | 603.7 MB/s | -20.9% | **623.6 MB/s** | 720.9 MB/s | -13.5% | 6.41 / 7.34 ms |
| `vless-tls-vision` | **371.9 MB/s** | 333.4 MB/s | +11.6% | **582.7 MB/s** | 478.6 MB/s | +21.8% | 9.83 / 11.38 ms |
| `vless-reality-vision` | **365.9 MB/s** | - | - | **548.5 MB/s** | - | - | 8.14 / - ms |
| `trojan-tls` | **358.9 MB/s** | 317.0 MB/s | +13.2% | **579.4 MB/s** | 501.7 MB/s | +15.5% | 6.91 / 11.53 ms |
| `hysteria2` | **197.5 MB/s** | 200.9 MB/s | -1.7% | **231.1 MB/s** | 216.6 MB/s | +6.7% | 6.51 / 7.50 ms |
| `snell-v6` | **363.7 MB/s** | 261.3 MB/s | +39.2% | **552.2 MB/s** | 483.1 MB/s | +14.3% | 7.86 / 8.46 ms |
