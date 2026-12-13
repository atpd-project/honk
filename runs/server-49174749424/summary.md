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
| `ss-aes256` | **698.7 MB/s** | 513.9 MB/s | +35.9% | **863.6 MB/s** | 802.2 MB/s | +7.6% | 4.86 / 2.99 ms |
| `ss-chacha20` | **681.4 MB/s** | 466.6 MB/s | +46.0% | **798.3 MB/s** | 709.6 MB/s | +12.5% | 3.66 / 4.20 ms |
| `ss-2022` | **731.1 MB/s** | 655.9 MB/s | +11.5% | **944.6 MB/s** | 893.0 MB/s | +5.8% | 4.19 / 5.33 ms |
| `ss-2022-multi` | **708.3 MB/s** | 677.8 MB/s | +4.5% | **884.6 MB/s** | 897.6 MB/s | -1.4% | 4.48 / 3.71 ms |
| `vless-plain` | **702.1 MB/s** | 914.0 MB/s | -23.2% | **1021.2 MB/s** | 990.0 MB/s | +3.1% | 3.51 / 4.36 ms |
| `vless-tls-vision` | **613.3 MB/s** | 516.7 MB/s | +18.7% | **845.0 MB/s** | 742.9 MB/s | +13.7% | 4.31 / 7.23 ms |
| `vless-reality-vision` | **623.6 MB/s** | - | - | **881.7 MB/s** | - | - | 5.90 / - ms |
| `trojan-tls` | **664.5 MB/s** | 558.5 MB/s | +19.0% | **921.7 MB/s** | 863.9 MB/s | +6.7% | 7.48 / 6.17 ms |
| `hysteria2` | **417.1 MB/s** | 297.7 MB/s | +40.1% | **432.7 MB/s** | 358.7 MB/s | +20.6% | 3.73 / 5.17 ms |
