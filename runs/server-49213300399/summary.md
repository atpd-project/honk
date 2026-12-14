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
| `ss-aes256` | **532.3 MB/s** | 371.1 MB/s | +43.5% | **660.2 MB/s** | 599.4 MB/s | +10.1% | 6.35 / 5.99 ms |
| `ss-chacha20` | **476.4 MB/s** | 343.1 MB/s | +38.9% | **580.2 MB/s** | 544.0 MB/s | +6.7% | 4.70 / 5.84 ms |
| `ss-2022` | **607.2 MB/s** | 505.8 MB/s | +20.1% | **718.9 MB/s** | 692.1 MB/s | +3.9% | 5.18 / 6.46 ms |
| `ss-2022-multi` | **668.1 MB/s** | 543.7 MB/s | +22.9% | **817.5 MB/s** | 744.5 MB/s | +9.8% | 5.35 / 5.23 ms |
| `vless-plain` | **758.5 MB/s** | 699.4 MB/s | +8.4% | **845.8 MB/s** | 819.4 MB/s | +3.2% | 4.70 / 5.76 ms |
| `vless-tls-vision` | **479.7 MB/s** | 409.0 MB/s | +17.3% | **653.5 MB/s** | 573.6 MB/s | +13.9% | 8.35 / 11.23 ms |
| `vless-reality-vision` | **482.3 MB/s** | 382.9 MB/s | +25.9% | **687.0 MB/s** | 579.3 MB/s | +18.6% | 9.48 / 30.82 ms |
| `trojan-tls` | **503.9 MB/s** | 407.1 MB/s | +23.8% | **687.1 MB/s** | 617.7 MB/s | +11.2% | 7.83 / 12.56 ms |
| `hysteria2` | **294.0 MB/s** | 269.8 MB/s | +9.0% | **309.1 MB/s** | 276.5 MB/s | +11.8% | 5.77 / 7.54 ms |
| `snell-v6` | **404.5 MB/s** | 326.0 MB/s | +24.1% | **687.4 MB/s** | 529.0 MB/s | +30.0% | 7.57 / 4.69 ms |
