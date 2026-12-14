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
| `ss-aes256` | **533.8 MB/s** | 359.7 MB/s | +48.4% | **686.8 MB/s** | 617.8 MB/s | +11.2% | 5.68 / 6.48 ms |
| `ss-chacha20` | **516.9 MB/s** | 357.2 MB/s | +44.7% | **592.7 MB/s** | 537.4 MB/s | +10.3% | 5.59 / 5.03 ms |
| `ss-2022` | **570.2 MB/s** | 560.6 MB/s | +1.7% | **656.7 MB/s** | 637.3 MB/s | +3.0% | 5.63 / 5.18 ms |
| `ss-2022-multi` | **558.1 MB/s** | 555.3 MB/s | +0.5% | **789.5 MB/s** | 793.8 MB/s | -0.5% | 5.18 / 5.37 ms |
| `vless-plain` | **547.3 MB/s** | 732.2 MB/s | -25.2% | **858.1 MB/s** | 791.6 MB/s | +8.4% | 3.74 / 5.38 ms |
| `vless-tls-vision` | **394.9 MB/s** | 407.2 MB/s | -3.0% | **691.1 MB/s** | 589.2 MB/s | +17.3% | 5.81 / 10.40 ms |
| `vless-reality-vision` | **533.4 MB/s** | - | - | **677.3 MB/s** | - | - | 8.12 / - ms |
| `trojan-tls` | **522.8 MB/s** | 411.0 MB/s | +27.2% | **719.6 MB/s** | 616.6 MB/s | +16.7% | 6.99 / 10.91 ms |
| `hysteria2` | **302.6 MB/s** | 281.3 MB/s | +7.6% | **327.2 MB/s** | 287.1 MB/s | +13.9% | 3.81 / 5.66 ms |
| `snell-v6` | **437.8 MB/s** | 323.1 MB/s | +35.5% | **693.9 MB/s** | 556.8 MB/s | +24.6% | 5.87 / 6.12 ms |
