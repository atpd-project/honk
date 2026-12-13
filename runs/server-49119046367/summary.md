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
| `ss-aes256` | **488.0 MB/s** | 426.9 MB/s | 352.5 MB/s | **583.7 MB/s** | 665.6 MB/s | 531.2 MB/s | 4.73 / 5.56 / 7.01 ms |
| `ss-chacha20` | **430.2 MB/s** | 382.0 MB/s | 343.9 MB/s | **564.0 MB/s** | 547.2 MB/s | 518.1 MB/s | 5.43 / 7.26 / 6.78 ms |
| `ss-2022` | **525.3 MB/s** | 467.2 MB/s | 471.9 MB/s | **574.2 MB/s** | 611.1 MB/s | 658.4 MB/s | 5.94 / 5.87 / 7.66 ms |
| `ss-2022-multi` | **510.0 MB/s** | - | 518.5 MB/s | **646.9 MB/s** | - | 577.9 MB/s | 6.82 / - / 6.32 ms |
| `vless-plain` | **521.9 MB/s** | - | 517.3 MB/s | **680.5 MB/s** | - | 699.6 MB/s | 7.37 / - / 9.08 ms |
| `vless-tls-vision` | **330.7 MB/s** | 321.5 MB/s | 312.8 MB/s | **566.7 MB/s** | 449.0 MB/s | 514.1 MB/s | 8.88 / 10.94 / 9.44 ms |
| `vless-reality-vision` | **368.6 MB/s** | 295.1 MB/s | - | **548.5 MB/s** | 422.9 MB/s | - | 8.36 / 125.96 / - ms |
| `trojan-tls` | **384.1 MB/s** | - | 325.1 MB/s | **563.0 MB/s** | - | 572.3 MB/s | 9.55 / - / 8.74 ms |
| `hysteria2` | **181.6 MB/s** | - | 208.3 MB/s | **340.5 MB/s** | - | 322.3 MB/s | 14.59 / - / 19.83 ms |
