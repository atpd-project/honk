## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.50 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)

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
| `snell-v6` | **PASS** | 64 KiB SHA-256 verified |

### 2. End-to-End Speed Comparison (`honk.exe↔honk.exe` vs `sing-box.exe↔sing-box.exe`)

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **500.6 MB/s** | 263.1 MB/s | +90.2% | **1313.7 MB/s** | 534.9 MB/s | +145.6% | 1.63 / 1.95 ms |
| `ss-chacha20` | **663.3 MB/s** | 229.9 MB/s | +188.5% | **894.0 MB/s** | 501.9 MB/s | +78.1% | 1.55 / 2.08 ms |
| `ss-2022` | **377.1 MB/s** | 361.4 MB/s | +4.4% | **1275.7 MB/s** | 1168.5 MB/s | +9.2% | 1.58 / 1.91 ms |
| `vless-plain` | **1247.5 MB/s** | 735.1 MB/s | +69.7% | **1942.5 MB/s** | 2132.7 MB/s | -8.9% | 1.70 / 1.87 ms |
| `vless-tls-vision` | **255.4 MB/s** | 361.9 MB/s | -29.4% | **402.6 MB/s** | 616.7 MB/s | -34.7% | 6.62 / 2.89 ms |
| `trojan-tls` | **402.1 MB/s** | 346.2 MB/s | +16.2% | **880.1 MB/s** | 619.7 MB/s | +42.0% | 6.90 / 2.90 ms |
| `hysteria2` | **118.5 MB/s** | 89.5 MB/s | +32.3% | **127.5 MB/s** | 83.6 MB/s | +52.5% | 1.80 / 1.98 ms |
| `snell-v6` | **266.2 MB/s** | 314.6 MB/s | -15.4% | **500.9 MB/s** | 467.4 MB/s | +7.2% | 6.87 / 2.47 ms |
