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
| `ss-aes256` | **388.1 MB/s** | 366.0 MB/s | 381.1 MB/s | **602.8 MB/s** | 713.7 MB/s | 643.0 MB/s | 5.18 / 6.00 / 5.34 ms |
| `ss-chacha20` | **299.6 MB/s** | 321.0 MB/s | 337.1 MB/s | **548.1 MB/s** | 515.8 MB/s | 581.1 MB/s | 4.29 / 5.05 / 6.06 ms |
| `ss-2022` | **402.7 MB/s** | - | - | **630.5 MB/s** | - | - | 5.17 / - / - ms |
| `ss-2022-multi` | **389.8 MB/s** | - | - | **666.2 MB/s** | - | - | 4.14 / - / - ms |
| `vless-plain` | **429.8 MB/s** | - | 435.1 MB/s | **677.9 MB/s** | - | 678.7 MB/s | 5.22 / - / 4.88 ms |
| `vless-tls-vision` | **393.5 MB/s** | 363.5 MB/s | 341.6 MB/s | **607.0 MB/s** | 624.6 MB/s | 613.9 MB/s | 5.97 / 7.29 / 8.65 ms |
| `vless-reality-vision` | **348.1 MB/s** | 323.3 MB/s | - | **603.7 MB/s** | 489.1 MB/s | - | 7.74 / 123.14 / - ms |
| `trojan-tls` | **337.5 MB/s** | - | 415.9 MB/s | **650.0 MB/s** | - | 668.6 MB/s | 5.98 / - / 9.73 ms |
| `hysteria2` | **246.4 MB/s** | - | 270.1 MB/s | **347.0 MB/s** | - | 385.4 MB/s | 17.04 / - / 22.00 ms |
