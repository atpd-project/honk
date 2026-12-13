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
| `ss-aes256` | **648.4 MB/s** | 522.9 MB/s | 470.4 MB/s | **738.6 MB/s** | 725.5 MB/s | 689.2 MB/s | 5.69 / 5.06 / 5.34 ms |
| `ss-chacha20` | **498.7 MB/s** | 444.0 MB/s | 405.0 MB/s | **625.0 MB/s** | 595.8 MB/s | 614.3 MB/s | 4.84 / 4.78 / 6.47 ms |
| `ss-2022` | **685.5 MB/s** | 512.6 MB/s | 600.4 MB/s | **802.2 MB/s** | 774.7 MB/s | 710.2 MB/s | 4.68 / 5.64 / 4.77 ms |
| `ss-2022-multi` | **690.1 MB/s** | - | 577.8 MB/s | **748.6 MB/s** | - | 766.3 MB/s | 4.42 / - / 6.38 ms |
| `vless-plain` | **723.9 MB/s** | - | 745.4 MB/s | **746.7 MB/s** | - | 760.0 MB/s | 4.93 / - / 4.94 ms |
| `vless-tls-vision` | **443.5 MB/s** | 417.0 MB/s | 393.7 MB/s | **681.1 MB/s** | 543.7 MB/s | 602.1 MB/s | 6.00 / 8.15 / 10.56 ms |
| `vless-reality-vision` | **444.8 MB/s** | 317.7 MB/s | - | **696.2 MB/s** | 463.6 MB/s | - | 5.33 / 125.81 / - ms |
| `trojan-tls` | **537.2 MB/s** | - | 445.2 MB/s | **772.0 MB/s** | - | 644.3 MB/s | 7.45 / - / 7.14 ms |
| `hysteria2` | **259.6 MB/s** | - | 288.6 MB/s | **442.6 MB/s** | - | 416.6 MB/s | 9.04 / - / 12.57 ms |
