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
| `ss-aes256` | **716.5 MB/s** | 608.7 MB/s | 589.6 MB/s | **857.8 MB/s** | 835.0 MB/s | 882.8 MB/s | 3.30 / 4.13 / 4.10 ms |
| `ss-chacha20` | **512.0 MB/s** | 496.5 MB/s | 491.5 MB/s | **736.6 MB/s** | 721.0 MB/s | 758.9 MB/s | 4.15 / 4.59 / 5.28 ms |
| `ss-2022` | **677.1 MB/s** | 662.8 MB/s | 665.2 MB/s | **864.1 MB/s** | 839.6 MB/s | 870.0 MB/s | 3.75 / 5.42 / 4.96 ms |
| `ss-2022-multi` | **666.2 MB/s** | - | 687.4 MB/s | **891.8 MB/s** | - | 848.0 MB/s | 3.57 / - / 4.82 ms |
| `vless-plain` | **718.5 MB/s** | - | 824.2 MB/s | **969.0 MB/s** | - | 884.8 MB/s | 4.13 / - / 4.39 ms |
| `vless-tls-vision` | **676.5 MB/s** | 594.8 MB/s | 578.3 MB/s | **855.7 MB/s** | 817.7 MB/s | 844.4 MB/s | 5.01 / 6.39 / 9.57 ms |
| `vless-reality-vision` | **677.7 MB/s** | 464.8 MB/s | - | **848.0 MB/s** | 610.5 MB/s | - | 5.04 / 122.29 / - ms |
| `trojan-tls` | **722.7 MB/s** | - | 602.7 MB/s | **883.1 MB/s** | - | 875.7 MB/s | 5.92 / - / 8.50 ms |
| `hysteria2` | **369.1 MB/s** | - | 366.4 MB/s | **568.6 MB/s** | - | 501.4 MB/s | 6.62 / - / 14.75 ms |
