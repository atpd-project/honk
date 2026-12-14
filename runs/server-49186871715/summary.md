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
| `ss-aes256` | **614.0 MB/s** | 466.9 MB/s | +31.5% | **744.0 MB/s** | 744.4 MB/s | -0.1% | 4.42 / 5.32 ms |
| `ss-chacha20` | **592.7 MB/s** | 399.9 MB/s | +48.2% | **652.9 MB/s** | 649.9 MB/s | +0.5% | 4.68 / 3.79 ms |
| `ss-2022` | **617.3 MB/s** | 631.5 MB/s | -2.3% | **811.7 MB/s** | 741.4 MB/s | +9.5% | 3.96 / 4.71 ms |
| `ss-2022-multi` | **620.6 MB/s** | 651.7 MB/s | -4.8% | **747.6 MB/s** | 767.1 MB/s | -2.5% | 4.60 / 4.81 ms |
| `vless-plain` | **623.1 MB/s** | 796.4 MB/s | -21.8% | **850.0 MB/s** | 887.4 MB/s | -4.2% | 3.70 / 5.79 ms |
| `vless-tls-vision` | **564.2 MB/s** | 465.4 MB/s | +21.2% | **712.1 MB/s** | 658.6 MB/s | +8.1% | 5.67 / 8.99 ms |
| `vless-reality-vision` | **563.9 MB/s** | - | - | **750.5 MB/s** | - | - | 7.39 / - ms |
| `trojan-tls` | **533.6 MB/s** | 507.2 MB/s | +5.2% | **801.7 MB/s** | 725.9 MB/s | +10.5% | 4.86 / 7.47 ms |
| `hysteria2` | **359.5 MB/s** | 317.2 MB/s | +13.3% | **387.7 MB/s** | 319.5 MB/s | +21.3% | 3.99 / 5.32 ms |
| `snell-v6` | **475.0 MB/s** | 378.5 MB/s | +25.5% | **754.2 MB/s** | 642.2 MB/s | +17.4% | 4.90 / 4.90 ms |
