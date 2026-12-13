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
| `ss-aes256` | **761.3 MB/s** | 716.9 MB/s | 619.0 MB/s | **847.3 MB/s** | 941.6 MB/s | 859.0 MB/s | 4.16 / 3.51 / 4.09 ms |
| `ss-chacha20` | **681.9 MB/s** | 594.5 MB/s | 574.6 MB/s | **816.0 MB/s** | 863.2 MB/s | 810.8 MB/s | 3.76 / 3.86 / 3.92 ms |
| `ss-2022` | **756.7 MB/s** | 730.2 MB/s | 768.5 MB/s | **983.2 MB/s** | 1022.8 MB/s | 1018.8 MB/s | 3.34 / 4.14 / 4.50 ms |
| `ss-2022-multi` | **778.5 MB/s** | - | 760.8 MB/s | **969.1 MB/s** | - | 918.5 MB/s | 3.07 / - / 3.75 ms |
| `vless-plain` | **766.9 MB/s** | - | 956.1 MB/s | **893.4 MB/s** | - | 1080.4 MB/s | 4.59 / - / 4.24 ms |
| `vless-tls-vision` | **707.7 MB/s** | 563.1 MB/s | 569.0 MB/s | **900.7 MB/s** | 759.9 MB/s | 797.7 MB/s | 5.33 / 7.96 / 6.57 ms |
| `vless-reality-vision` | **634.6 MB/s** | 427.4 MB/s | - | **890.7 MB/s** | 571.8 MB/s | - | 5.71 / 121.56 / - ms |
| `trojan-tls` | **679.3 MB/s** | - | 542.4 MB/s | **930.3 MB/s** | - | 848.6 MB/s | 5.52 / - / 6.47 ms |
| `hysteria2` | **349.6 MB/s** | - | 412.6 MB/s | **603.1 MB/s** | - | 550.3 MB/s | 6.25 / - / 12.57 ms |
