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
| `ss-aes256` | **486.8 MB/s** | 301.3 MB/s | +61.6% | **549.5 MB/s** | 512.0 MB/s | +7.3% | 6.86 / 6.75 ms |
| `ss-chacha20` | **427.9 MB/s** | 266.6 MB/s | +60.5% | **519.8 MB/s** | 456.4 MB/s | +13.9% | 7.44 / 7.36 ms |
| `ss-2022` | **494.2 MB/s** | 433.7 MB/s | +13.9% | **592.5 MB/s** | 602.7 MB/s | -1.7% | 8.18 / 9.80 ms |
| `ss-2022-multi` | **467.2 MB/s** | 460.5 MB/s | +1.5% | **621.8 MB/s** | 594.7 MB/s | +4.6% | 6.34 / 8.32 ms |
| `vless-plain` | **502.0 MB/s** | 624.6 MB/s | -19.6% | **690.0 MB/s** | 721.2 MB/s | -4.3% | 6.74 / 6.28 ms |
| `vless-tls-vision` | **313.4 MB/s** | 303.4 MB/s | +3.3% | **558.0 MB/s** | 492.2 MB/s | +13.4% | 10.32 / 11.73 ms |
| `vless-reality-vision` | **390.4 MB/s** | - | - | **529.9 MB/s** | - | - | 8.03 / - ms |
| `trojan-tls` | **406.8 MB/s** | 331.5 MB/s | +22.7% | **581.0 MB/s** | 507.2 MB/s | +14.6% | 8.87 / 8.09 ms |
| `hysteria2` | **175.7 MB/s** | 194.7 MB/s | -9.8% | **336.0 MB/s** | 230.0 MB/s | +46.1% | 20.10 / 6.15 ms |
