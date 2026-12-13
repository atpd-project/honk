## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.48 MiB` | **sing-box.exe**: `78.78 MiB` (`sing-box version 1.14.9`)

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
| `ss-aes256` | **1453.1 MB/s** | 420.4 MB/s | +245.6% | **1571.9 MB/s** | 810.6 MB/s | +93.9% | 1.05 / 1.33 ms |
| `ss-chacha20` | **724.4 MB/s** | 480.8 MB/s | +50.7% | **1295.4 MB/s** | 775.0 MB/s | +67.1% | 1.07 / 1.37 ms |
| `ss-2022` | **563.5 MB/s** | 476.8 MB/s | +18.2% | **2100.6 MB/s** | 1603.3 MB/s | +31.0% | 1.09 / 1.37 ms |
| `vless-plain` | **1924.2 MB/s** | 2202.1 MB/s | -12.6% | **2742.0 MB/s** | 2880.8 MB/s | -4.8% | 1.07 / 1.30 ms |
| `vless-tls-vision` | **515.2 MB/s** | 458.4 MB/s | +12.4% | **1126.7 MB/s** | 896.0 MB/s | +25.7% | 5.01 / 2.15 ms |
| `trojan-tls` | **692.3 MB/s** | 581.3 MB/s | +19.1% | **1510.7 MB/s** | 992.4 MB/s | +52.2% | 4.96 / 2.02 ms |
| `hysteria2` | **239.0 MB/s** | 63.7 MB/s | +275.1% | **233.8 MB/s** | 141.1 MB/s | +65.6% | 1.16 / 1.28 ms |
