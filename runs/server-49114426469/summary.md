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
| `ss-aes256` | **441.1 MB/s** | 383.2 MB/s | 359.6 MB/s | **576.8 MB/s** | 545.3 MB/s | 577.7 MB/s | 5.16 / 5.42 / 5.95 ms |
| `ss-chacha20` | **395.9 MB/s** | 324.3 MB/s | 310.4 MB/s | **515.7 MB/s** | 484.4 MB/s | 470.1 MB/s | 6.12 / 6.38 / 6.54 ms |
| `ss-2022` | **440.0 MB/s** | 394.3 MB/s | 434.3 MB/s | **589.5 MB/s** | 601.0 MB/s | 592.4 MB/s | 5.45 / 6.23 / 6.77 ms |
| `ss-2022-multi` | **463.1 MB/s** | - | 422.9 MB/s | **564.4 MB/s** | - | 568.4 MB/s | 5.01 / - / 6.85 ms |
| `vless-plain` | **469.5 MB/s** | - | 497.4 MB/s | **712.3 MB/s** | - | 606.4 MB/s | 5.32 / - / 7.38 ms |
| `vless-tls-vision` | **425.0 MB/s** | 344.6 MB/s | 360.2 MB/s | **587.3 MB/s** | 478.6 MB/s | 549.4 MB/s | 6.42 / 9.10 / 12.88 ms |
| `vless-reality-vision` | **377.4 MB/s** | 290.7 MB/s | - | **547.7 MB/s** | 425.2 MB/s | - | 6.97 / 132.29 / - ms |
| `trojan-tls` | **411.1 MB/s** | - | 350.0 MB/s | **614.1 MB/s** | - | 593.5 MB/s | 7.88 / - / 9.24 ms |
| `hysteria2` | **200.5 MB/s** | - | 207.5 MB/s | **342.4 MB/s** | - | 334.3 MB/s | 15.95 / - / 21.24 ms |
