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
| `ss-aes256` | **572.6 MB/s** | 368.2 MB/s | +55.5% | **693.8 MB/s** | 622.8 MB/s | +11.4% | 5.30 / 4.89 ms |
| `ss-chacha20` | **490.9 MB/s** | 346.0 MB/s | +41.9% | **652.5 MB/s** | 540.2 MB/s | +20.8% | 4.90 / 5.86 ms |
| `ss-2022` | **588.4 MB/s** | 521.9 MB/s | +12.7% | **630.6 MB/s** | 670.8 MB/s | -6.0% | 6.01 / 5.89 ms |
| `ss-2022-multi` | **589.5 MB/s** | 517.2 MB/s | +14.0% | **834.3 MB/s** | 721.7 MB/s | +15.6% | 4.95 / 4.98 ms |
| `vless-plain` | **559.9 MB/s** | 740.1 MB/s | -24.3% | **724.7 MB/s** | 702.4 MB/s | +3.2% | 6.07 / 6.14 ms |
| `vless-tls-vision` | **538.3 MB/s** | 429.8 MB/s | +25.2% | **697.4 MB/s** | 617.0 MB/s | +13.0% | 7.74 / 9.34 ms |
| `vless-reality-vision` | **509.3 MB/s** | - | - | **719.1 MB/s** | - | - | 7.25 / - ms |
| `trojan-tls` | **513.3 MB/s** | 423.4 MB/s | +21.2% | **725.5 MB/s** | 609.0 MB/s | +19.1% | 6.12 / 11.95 ms |
| `hysteria2` | **300.1 MB/s** | 281.3 MB/s | +6.7% | **326.8 MB/s** | 306.7 MB/s | +6.5% | 4.93 / 5.98 ms |
| `snell-v6` | **445.9 MB/s** | 317.7 MB/s | +40.4% | **682.3 MB/s** | 567.8 MB/s | +20.2% | 7.64 / 5.53 ms |
