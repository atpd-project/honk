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
| `ss-aes256` | **477.6 MB/s** | - | 444.3 MB/s | **737.3 MB/s** | - | 799.3 MB/s | 3.21 / - / 4.84 ms |
| `ss-chacha20` | **400.3 MB/s** | - | 382.5 MB/s | **626.1 MB/s** | - | 675.8 MB/s | 3.49 / - / 4.02 ms |
| `ss-2022` | **501.9 MB/s** | - | - | **806.3 MB/s** | - | - | 3.65 / - / - ms |
| `ss-2022-multi` | **511.9 MB/s** | - | - | **804.9 MB/s** | - | - | 4.66 / - / - ms |
| `vless-plain` | **500.1 MB/s** | - | 441.6 MB/s | **796.2 MB/s** | - | 878.4 MB/s | 4.56 / - / 4.25 ms |
| `vless-tls-vision` | **450.3 MB/s** | - | 324.8 MB/s | **645.6 MB/s** | - | 526.3 MB/s | 6.94 / - / 4.92 ms |
| `vless-reality-vision` | **422.4 MB/s** | - | - | **724.7 MB/s** | - | - | 6.70 / - / - ms |
| `trojan-tls` | **436.2 MB/s** | - | 482.0 MB/s | **692.4 MB/s** | - | 834.0 MB/s | 4.92 / - / 5.03 ms |
| `hysteria2` | **316.1 MB/s** | - | 321.9 MB/s | **449.0 MB/s** | - | 460.1 MB/s | 10.64 / - / 13.79 ms |
