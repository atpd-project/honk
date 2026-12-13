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
| `ss-aes256` | **855.5 MB/s** | 241.3 MB/s | +254.6% | **1183.2 MB/s** | 508.2 MB/s | +132.8% | 1.59 / 1.95 ms |
| `ss-chacha20` | **641.1 MB/s** | 333.7 MB/s | +92.1% | **818.4 MB/s** | 507.8 MB/s | +61.1% | 1.56 / 2.02 ms |
| `ss-2022` | **572.1 MB/s** | 526.4 MB/s | +8.7% | **1232.5 MB/s** | 1041.1 MB/s | +18.4% | 1.59 / 1.96 ms |
| `vless-plain` | **1615.4 MB/s** | 407.0 MB/s | +296.9% | **2322.6 MB/s** | 2080.9 MB/s | +11.6% | 1.64 / 1.89 ms |
| `vless-tls-vision` | **225.9 MB/s** | 377.2 MB/s | -40.1% | **554.1 MB/s** | 626.7 MB/s | -11.6% | 6.69 / 2.92 ms |
| `trojan-tls` | **412.0 MB/s** | 382.9 MB/s | +7.6% | **934.6 MB/s** | 639.0 MB/s | +46.3% | 6.70 / 2.91 ms |
| `hysteria2` | **125.2 MB/s** | 93.0 MB/s | +34.6% | **128.1 MB/s** | 83.5 MB/s | +53.5% | 1.66 / 1.91 ms |
