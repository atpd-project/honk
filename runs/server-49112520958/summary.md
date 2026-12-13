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
| `routing-block` | **PASS** | domain(suffix: blocked.invalid) rejected |
| `vless-reality-fallback` | **PASS** | unauthorized TLS spliced to fallback_dest |
| `shadowtls-v3-fallback` | **PASS** | unauthorized TLS spliced to handshake_dest |

### 2. Server Speed Comparison (`honk` vs `meow-rs` vs `sing-box`, unified `honk` client)

| Protocol | `honk` 1-Stream | `meow-rs` 1-Stream | `sing-box` 1-Stream | `honk` 4-Stream | `meow-rs` 4-Stream | `sing-box` 4-Stream | p50 (`honk` / `meow` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **667.1 MB/s** | 568.5 MB/s | 601.1 MB/s | **866.5 MB/s** | 903.6 MB/s | 906.2 MB/s | 4.96 / 4.72 / 4.00 ms |
| `ss-chacha20` | **570.8 MB/s** | 506.6 MB/s | 513.8 MB/s | **739.8 MB/s** | 700.1 MB/s | 696.6 MB/s | 4.17 / 3.94 / 3.81 ms |
| `ss-2022` | **673.7 MB/s** | 645.9 MB/s | 680.8 MB/s | **790.1 MB/s** | 884.3 MB/s | 876.0 MB/s | 4.24 / 3.49 / 3.92 ms |
| `ss-2022-multi` | **677.5 MB/s** | - | 644.6 MB/s | **839.5 MB/s** | - | 870.0 MB/s | 3.88 / - / 4.15 ms |
| `vless-plain` | **854.7 MB/s** | - | 783.8 MB/s | **1006.1 MB/s** | - | 975.3 MB/s | 5.03 / - / 4.43 ms |
| `vless-tls-vision` | **657.1 MB/s** | 583.4 MB/s | 571.5 MB/s | **872.3 MB/s** | 730.0 MB/s | 815.5 MB/s | 4.45 / 5.31 / 7.24 ms |
| `vless-reality-vision` | **681.4 MB/s** | 463.2 MB/s | - | **899.3 MB/s** | 598.3 MB/s | - | 7.80 / 144.31 / - ms |
| `trojan-tls` | **702.5 MB/s** | - | 615.6 MB/s | **893.6 MB/s** | - | 872.5 MB/s | 7.66 / - / 8.19 ms |
| `hysteria2` | **366.3 MB/s** | - | 355.9 MB/s | **533.9 MB/s** | - | 517.1 MB/s | 11.89 / - / 10.67 ms |
