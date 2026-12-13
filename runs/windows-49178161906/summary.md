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
| `ss-aes256` | **772.5 MB/s** | 210.1 MB/s | +267.7% | **1161.8 MB/s** | 529.6 MB/s | +119.4% | 1.58 / 2.02 ms |
| `ss-chacha20` | **608.3 MB/s** | 242.3 MB/s | +151.1% | **903.3 MB/s** | 447.8 MB/s | +101.7% | 1.55 / 2.00 ms |
| `ss-2022` | **584.2 MB/s** | 494.0 MB/s | +18.3% | **1483.9 MB/s** | 1059.3 MB/s | +40.1% | 1.57 / 2.08 ms |
| `vless-plain` | **793.5 MB/s** | 1565.7 MB/s | -49.3% | **1807.0 MB/s** | 2091.1 MB/s | -13.6% | 1.64 / 1.88 ms |
| `vless-tls-vision` | **199.6 MB/s** | 365.7 MB/s | -45.4% | **483.2 MB/s** | 591.5 MB/s | -18.3% | 7.26 / 3.04 ms |
| `trojan-tls` | **701.8 MB/s** | 395.9 MB/s | +77.3% | **869.8 MB/s** | 595.7 MB/s | +46.0% | 7.26 / 2.90 ms |
| `hysteria2` | **118.9 MB/s** | 92.5 MB/s | +28.5% | **133.2 MB/s** | 83.7 MB/s | +59.2% | 1.63 / 1.93 ms |
| `snell-v6` | **377.7 MB/s** | 216.5 MB/s | +74.5% | **628.0 MB/s** | 471.3 MB/s | +33.3% | 1.72 / 2.45 ms |
