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
| `ss-aes256` | **469.2 MB/s** | 439.0 MB/s | 396.1 MB/s | **612.2 MB/s** | 566.8 MB/s | 542.5 MB/s | 7.01 / 7.33 / 7.15 ms |
| `ss-chacha20` | **448.2 MB/s** | 391.6 MB/s | 340.8 MB/s | **544.5 MB/s** | 515.7 MB/s | 535.6 MB/s | 6.73 / 7.90 / 7.01 ms |
| `ss-2022` | **426.0 MB/s** | 419.2 MB/s | 463.6 MB/s | **585.6 MB/s** | 588.6 MB/s | 604.2 MB/s | 6.39 / 7.95 / 7.45 ms |
| `ss-2022-multi` | **455.7 MB/s** | - | 450.1 MB/s | **662.2 MB/s** | - | 588.8 MB/s | 6.91 / - / 6.21 ms |
| `vless-plain` | **502.1 MB/s** | - | 607.7 MB/s | **607.4 MB/s** | - | 749.1 MB/s | 5.95 / - / 6.69 ms |
| `vless-tls-vision` | **386.7 MB/s** | 303.0 MB/s | 303.1 MB/s | **590.3 MB/s** | 402.3 MB/s | 505.7 MB/s | 8.16 / 13.05 / 11.12 ms |
| `vless-reality-vision` | **384.0 MB/s** | 254.7 MB/s | - | **565.7 MB/s** | 405.2 MB/s | - | 9.78 / 129.03 / - ms |
| `trojan-tls` | **422.8 MB/s** | - | 373.8 MB/s | **535.1 MB/s** | - | 544.8 MB/s | 8.01 / - / 12.11 ms |
| `hysteria2` | **177.8 MB/s** | - | 202.7 MB/s | **342.1 MB/s** | - | 313.1 MB/s | 15.53 / - / 22.98 ms |
