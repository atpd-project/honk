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
| `ss-aes256` | **466.0 MB/s** | 515.2 MB/s | 483.5 MB/s | **679.5 MB/s** | 768.1 MB/s | 689.7 MB/s | 4.53 / 5.26 / 5.09 ms |
| `ss-chacha20` | **452.8 MB/s** | 443.9 MB/s | 458.4 MB/s | **573.5 MB/s** | 634.5 MB/s | 613.3 MB/s | 4.31 / 4.81 / 5.58 ms |
| `ss-2022` | **504.4 MB/s** | 497.2 MB/s | 583.6 MB/s | **710.7 MB/s** | 747.7 MB/s | 724.9 MB/s | 4.53 / 6.22 / 5.05 ms |
| `ss-2022-multi` | **539.5 MB/s** | - | 639.3 MB/s | **681.6 MB/s** | - | 743.9 MB/s | 4.85 / - / 4.96 ms |
| `vless-plain` | **625.9 MB/s** | - | 653.4 MB/s | **694.7 MB/s** | - | 848.2 MB/s | 3.89 / - / 5.52 ms |
| `vless-tls-vision` | **352.1 MB/s** | 427.2 MB/s | 432.1 MB/s | **613.5 MB/s** | 535.9 MB/s | 596.0 MB/s | 6.80 / 6.87 / 9.59 ms |
| `vless-reality-vision` | **391.9 MB/s** | 350.2 MB/s | - | **570.4 MB/s** | 480.4 MB/s | - | 7.79 / 125.21 / - ms |
| `trojan-tls` | **494.8 MB/s** | - | 443.5 MB/s | **762.1 MB/s** | - | 682.6 MB/s | 7.38 / - / 8.64 ms |
| `hysteria2` | **273.7 MB/s** | - | 291.3 MB/s | **457.6 MB/s** | - | 415.3 MB/s | 14.21 / - / 20.28 ms |
