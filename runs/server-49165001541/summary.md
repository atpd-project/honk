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
| `ss-aes256` | **598.7 MB/s** | 377.4 MB/s | +58.7% | **582.3 MB/s** | 649.1 MB/s | -10.3% | 5.19 / 5.99 ms |
| `ss-chacha20` | **483.3 MB/s** | 357.5 MB/s | +35.2% | **637.3 MB/s** | 574.0 MB/s | +11.0% | 5.23 / 5.07 ms |
| `ss-2022` | **597.0 MB/s** | 546.4 MB/s | +9.3% | **803.5 MB/s** | 707.1 MB/s | +13.6% | 4.59 / 4.79 ms |
| `ss-2022-multi` | **612.2 MB/s** | 566.8 MB/s | +8.0% | **717.2 MB/s** | 735.8 MB/s | -2.5% | 7.08 / 5.38 ms |
| `vless-plain` | **592.5 MB/s** | 769.2 MB/s | -23.0% | **753.1 MB/s** | 840.0 MB/s | -10.3% | 4.72 / 7.05 ms |
| `vless-tls-vision` | **475.5 MB/s** | 417.2 MB/s | +14.0% | **741.9 MB/s** | 585.5 MB/s | +26.7% | 6.62 / 11.65 ms |
| `vless-reality-vision` | **506.2 MB/s** | - | - | **723.9 MB/s** | - | - | 7.19 / - ms |
| `trojan-tls` | **532.6 MB/s** | 435.7 MB/s | +22.2% | **792.7 MB/s** | 673.6 MB/s | +17.7% | 7.84 / 10.00 ms |
| `hysteria2` | **252.7 MB/s** | 288.7 MB/s | -12.5% | **255.4 MB/s** | 294.1 MB/s | -13.2% | 4.77 / 5.30 ms |
