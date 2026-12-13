## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.44 MiB` | **sing-box.exe**: `78.78 MiB` (`sing-box version 1.14.9`)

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
| `ss-aes256` | **790.4 MB/s** | 237.0 MB/s | +233.5% | **1057.2 MB/s** | 534.1 MB/s | +97.9% | 2.23 / 1.96 ms |
| `ss-chacha20` | **627.6 MB/s** | 324.9 MB/s | +93.2% | **899.2 MB/s** | 471.6 MB/s | +90.7% | 2.54 / 1.95 ms |
| `ss-2022` | **461.6 MB/s** | 606.8 MB/s | -23.9% | **1323.3 MB/s** | 1116.7 MB/s | +18.5% | 2.98 / 2.07 ms |
| `vless-plain` | **330.6 MB/s** | 961.9 MB/s | -65.6% | **2097.2 MB/s** | 2227.4 MB/s | -5.8% | 3.42 / 1.87 ms |
| `vless-tls-vision` | **226.0 MB/s** | 355.4 MB/s | -36.4% | **473.7 MB/s** | 586.4 MB/s | -19.2% | 8.70 / 2.93 ms |
| `trojan-tls` | **675.8 MB/s** | 387.2 MB/s | +74.5% | **948.3 MB/s** | 625.0 MB/s | +51.7% | 9.43 / 3.04 ms |
| `hysteria2` | **104.3 MB/s** | 94.4 MB/s | +10.5% | **184.8 MB/s** | 88.1 MB/s | +109.8% | 10.30 / 2.12 ms |
