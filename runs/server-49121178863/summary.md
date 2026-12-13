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

### 2. Server Speed Comparison (`honk` vs `meow-rs` vs `sing-box`, unified `honk` client)

| Protocol | `honk` 1-Stream | `meow-rs` 1-Stream | `sing-box` 1-Stream | `honk` 4-Stream | `meow-rs` 4-Stream | `sing-box` 4-Stream | p50 (`honk` / `meow` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **619.5 MB/s** | 516.3 MB/s | 479.4 MB/s | **664.8 MB/s** | 688.0 MB/s | 640.8 MB/s | 4.79 / 5.31 / 5.88 ms |
| `ss-chacha20` | **492.4 MB/s** | 491.1 MB/s | 409.7 MB/s | **624.6 MB/s** | 619.2 MB/s | 603.8 MB/s | 4.61 / 4.15 / 4.90 ms |
| `ss-2022` | **586.2 MB/s** | 507.5 MB/s | 574.8 MB/s | **721.0 MB/s** | 752.4 MB/s | 758.3 MB/s | 5.48 / 4.65 / 6.27 ms |
| `ss-2022-multi` | **607.8 MB/s** | - | 593.1 MB/s | **738.2 MB/s** | - | 695.9 MB/s | 5.36 / - / 5.76 ms |
| `vless-plain` | **609.6 MB/s** | - | 759.1 MB/s | **745.0 MB/s** | - | 790.2 MB/s | 5.16 / - / 4.26 ms |
| `vless-tls-vision` | **492.0 MB/s** | 406.7 MB/s | 423.1 MB/s | **645.6 MB/s** | 550.9 MB/s | 603.0 MB/s | 7.43 / 10.47 / 9.33 ms |
| `vless-reality-vision` | **426.2 MB/s** | 340.0 MB/s | - | **678.4 MB/s** | 486.6 MB/s | - | 5.69 / 125.12 / - ms |
| `trojan-tls` | **488.6 MB/s** | - | 434.8 MB/s | **702.6 MB/s** | - | 674.9 MB/s | 6.67 / - / 7.45 ms |
| `hysteria2` | **259.3 MB/s** | - | 279.9 MB/s | **426.1 MB/s** | - | 391.2 MB/s | 11.46 / - / 16.36 ms |
