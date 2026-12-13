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
| `ss-aes256` | **464.3 MB/s** | 252.9 MB/s | +83.6% | **540.4 MB/s** | 471.2 MB/s | +14.7% | 6.71 / 7.18 ms |
| `ss-chacha20` | **407.5 MB/s** | 263.6 MB/s | +54.6% | **450.9 MB/s** | 464.4 MB/s | -2.9% | 5.32 / 11.02 ms |
| `ss-2022` | **425.4 MB/s** | 421.9 MB/s | +0.8% | **551.7 MB/s** | 571.9 MB/s | -3.5% | 6.34 / 7.09 ms |
| `ss-2022-multi` | **464.3 MB/s** | 429.3 MB/s | +8.2% | **657.6 MB/s** | 547.7 MB/s | +20.1% | 6.53 / 6.40 ms |
| `vless-plain` | **460.1 MB/s** | 567.7 MB/s | -19.0% | **671.8 MB/s** | 693.3 MB/s | -3.1% | 6.55 / 7.60 ms |
| `vless-tls-vision` | **356.1 MB/s** | 308.9 MB/s | +15.3% | **547.4 MB/s** | 471.2 MB/s | +16.2% | 9.54 / 12.25 ms |
| `vless-reality-vision` | **356.6 MB/s** | - | - | **475.5 MB/s** | - | - | 11.00 / - ms |
| `trojan-tls` | **446.9 MB/s** | 318.3 MB/s | +40.4% | **561.5 MB/s** | 483.6 MB/s | +16.1% | 10.53 / 12.79 ms |
| `hysteria2` | **193.0 MB/s** | 201.8 MB/s | -4.4% | **223.1 MB/s** | 197.1 MB/s | +13.2% | 5.25 / 7.84 ms |
| `snell-v6` | **319.6 MB/s** | 231.0 MB/s | +38.4% | **527.2 MB/s** | 458.2 MB/s | +15.1% | 7.59 / 9.72 ms |
