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
| `ss-aes256` | **438.2 MB/s** | 268.9 MB/s | +62.9% | **529.0 MB/s** | 481.6 MB/s | +9.8% | 5.97 / 6.85 ms |
| `ss-chacha20` | **412.3 MB/s** | 268.1 MB/s | +53.8% | **498.6 MB/s** | 450.2 MB/s | +10.7% | 7.41 / 8.77 ms |
| `ss-2022` | **419.9 MB/s** | 442.2 MB/s | -5.0% | **588.5 MB/s** | 556.8 MB/s | +5.7% | 6.12 / 8.48 ms |
| `ss-2022-multi` | **444.2 MB/s** | 434.1 MB/s | +2.3% | **538.1 MB/s** | 534.5 MB/s | +0.7% | 5.71 / 8.99 ms |
| `vless-plain` | **457.9 MB/s** | 594.2 MB/s | -22.9% | **647.7 MB/s** | 661.8 MB/s | -2.1% | 5.63 / 8.48 ms |
| `vless-tls-vision` | **415.3 MB/s** | 324.4 MB/s | +28.0% | **531.6 MB/s** | 484.1 MB/s | +9.8% | 10.01 / 13.71 ms |
| `vless-reality-vision` | **379.1 MB/s** | - | - | **577.3 MB/s** | - | - | 9.41 / - ms |
| `trojan-tls` | **377.9 MB/s** | 325.5 MB/s | +16.1% | **601.8 MB/s** | 507.5 MB/s | +18.6% | 8.98 / 11.04 ms |
| `hysteria2` | **192.8 MB/s** | 203.3 MB/s | -5.1% | **230.3 MB/s** | 224.6 MB/s | +2.5% | 7.54 / 8.16 ms |
| `snell-v6` | **319.5 MB/s** | 263.7 MB/s | +21.1% | **554.0 MB/s** | 443.9 MB/s | +24.8% | 7.46 / 9.87 ms |
