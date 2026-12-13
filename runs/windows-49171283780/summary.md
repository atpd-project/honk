## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.46 MiB` | **sing-box.exe**: `78.78 MiB` (`sing-box version 1.14.9`)

### 1. Functional E2E Matrix

| Test Case | Status | Details |
| :--- | :---: | :--- |
| `mixed-http` | **PASS** | HTTP proxy verified |
| `mixed-socks5` | **PASS** | 64 KiB SHA-256 verified |
| `ss-aes256` | **PASS** | 64 KiB SHA-256 verified |
| `routing-block` | **PASS** | blocked.invalid rejected |
| `ss-chacha20` | **PASS** | 64 KiB SHA-256 verified |
| `ss-2022` | **PASS** | 64 KiB SHA-256 verified |
| `vless-plain` | **PASS** | 64 KiB SHA-256 verified |
| `vless-tls-vision` | **PASS** | 64 KiB SHA-256 verified |
| `trojan-tls` | **PASS** | 64 KiB SHA-256 verified |
| `hysteria2` | **PASS** | 64 KiB SHA-256 verified |

### 2. End-to-End Speed Comparison (`honk.exe↔honk.exe` vs `sing-box.exe↔sing-box.exe`)

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **1051.7 MB/s** | 279.8 MB/s | +275.9% | **1446.6 MB/s** | 950.6 MB/s | +52.2% | 15.57 / 12.96 ms |
| `ss-chacha20` | **595.3 MB/s** | 481.6 MB/s | +23.6% | **975.1 MB/s** | 788.5 MB/s | +23.7% | 12.10 / 1.91 ms |
| `ss-2022` | **1441.5 MB/s** | 706.8 MB/s | +104.0% | **1960.1 MB/s** | 1464.9 MB/s | +33.8% | 1.23 / 1.75 ms |
| `vless-plain` | **472.1 MB/s** | 825.8 MB/s | -42.8% | **2655.0 MB/s** | 1824.3 MB/s | +45.5% | 1.41 / 15.15 ms |
| `vless-tls-vision` | **384.4 MB/s** | 639.3 MB/s | -39.9% | **1090.4 MB/s** | 1045.4 MB/s | +4.3% | 4.31 / 15.48 ms |
| `trojan-tls` | **612.3 MB/s** | 477.0 MB/s | +28.4% | **1562.7 MB/s** | 1025.6 MB/s | +52.4% | 15.44 / 2.50 ms |
| `hysteria2` | **256.2 MB/s** | 83.0 MB/s | +208.7% | **275.6 MB/s** | 179.7 MB/s | +53.4% | 15.13 / 6.47 ms |
