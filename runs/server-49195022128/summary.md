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
| `ss-aes256` | **636.1 MB/s** | 453.1 MB/s | +40.4% | **828.0 MB/s** | 744.7 MB/s | +11.2% | 4.74 / 5.99 ms |
| `ss-chacha20` | **582.0 MB/s** | 428.6 MB/s | +35.8% | **731.0 MB/s** | 663.0 MB/s | +10.3% | 4.34 / 4.53 ms |
| `ss-2022` | **624.8 MB/s** | 681.6 MB/s | -8.3% | **812.3 MB/s** | 817.4 MB/s | -0.6% | 4.32 / 6.95 ms |
| `ss-2022-multi` | **634.6 MB/s** | 668.7 MB/s | -5.1% | **843.9 MB/s** | 892.6 MB/s | -5.5% | 4.00 / 4.36 ms |
| `vless-plain` | **692.6 MB/s** | 878.1 MB/s | -21.1% | **934.8 MB/s** | 949.7 MB/s | -1.6% | 3.45 / 5.62 ms |
| `vless-tls-vision` | **600.8 MB/s** | 502.8 MB/s | +19.5% | **827.9 MB/s** | 748.5 MB/s | +10.6% | 5.78 / 7.47 ms |
| `vless-reality-vision` | **613.0 MB/s** | - | - | **852.4 MB/s** | - | - | 5.62 / - ms |
| `trojan-tls` | **632.2 MB/s** | 523.2 MB/s | +20.8% | **869.1 MB/s** | 746.5 MB/s | +16.4% | 5.03 / 8.57 ms |
| `hysteria2` | **385.1 MB/s** | 348.7 MB/s | +10.4% | **421.5 MB/s** | 345.4 MB/s | +22.0% | 3.30 / 5.19 ms |
| `snell-v6` | **486.8 MB/s** | 380.0 MB/s | +28.1% | **805.8 MB/s** | 670.6 MB/s | +20.1% | 4.25 / 6.78 ms |
