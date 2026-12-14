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
| `ss-aes256` | **589.2 MB/s** | 439.7 MB/s | +34.0% | **751.1 MB/s** | 608.7 MB/s | +23.4% | 3.91 / 4.98 ms |
| `ss-chacha20` | **551.7 MB/s** | 384.1 MB/s | +43.6% | **666.2 MB/s** | 620.7 MB/s | +7.3% | 3.74 / 5.54 ms |
| `ss-2022` | **557.2 MB/s** | 607.2 MB/s | -8.2% | **720.3 MB/s** | 723.7 MB/s | -0.5% | 4.11 / 5.97 ms |
| `ss-2022-multi` | **582.8 MB/s** | 617.7 MB/s | -5.7% | **790.6 MB/s** | 744.0 MB/s | +6.3% | 5.06 / 5.16 ms |
| `vless-plain` | **575.3 MB/s** | 812.6 MB/s | -29.2% | **761.9 MB/s** | 957.9 MB/s | -20.5% | 4.56 / 6.05 ms |
| `vless-tls-vision` | **497.5 MB/s** | 460.2 MB/s | +8.1% | **746.4 MB/s** | 667.6 MB/s | +11.8% | 6.12 / 10.80 ms |
| `vless-reality-vision` | **578.4 MB/s** | - | - | **735.1 MB/s** | - | - | 6.32 / - ms |
| `trojan-tls` | **561.0 MB/s** | 461.9 MB/s | +21.5% | **808.4 MB/s** | 699.0 MB/s | +15.6% | 7.50 / 8.04 ms |
| `hysteria2` | **340.1 MB/s** | 334.4 MB/s | +1.7% | **369.7 MB/s** | 327.6 MB/s | +12.9% | 3.89 / 4.61 ms |
| `snell-v6` | **481.1 MB/s** | 342.2 MB/s | +40.6% | **726.1 MB/s** | 581.0 MB/s | +25.0% | 6.62 / 5.38 ms |
