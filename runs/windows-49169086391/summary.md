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
| `ss-aes256` | **453.6 MB/s** | 341.6 MB/s | +32.8% | **1175.6 MB/s** | 545.7 MB/s | +115.4% | 1.61 / 2.20 ms |
| `ss-chacha20` | **400.8 MB/s** | 301.1 MB/s | +33.1% | **995.2 MB/s** | 501.9 MB/s | +98.3% | 1.56 / 2.05 ms |
| `ss-2022` | **640.8 MB/s** | 398.6 MB/s | +60.8% | **1470.9 MB/s** | 1147.4 MB/s | +28.2% | 1.53 / 2.12 ms |
| `vless-plain` | **707.6 MB/s** | 974.5 MB/s | -27.4% | **2328.1 MB/s** | 2208.8 MB/s | +5.4% | 1.54 / 2.05 ms |
| `vless-tls-vision` | **256.2 MB/s** | 378.0 MB/s | -32.2% | **554.1 MB/s** | 633.5 MB/s | -12.5% | 10.72 / 3.07 ms |
| `trojan-tls` | **692.0 MB/s** | 381.7 MB/s | +81.3% | **992.1 MB/s** | 640.4 MB/s | +54.9% | 7.18 / 3.11 ms |
| `hysteria2` | **130.0 MB/s** | 106.6 MB/s | +21.9% | **134.1 MB/s** | 99.8 MB/s | +34.3% | 1.67 / 2.08 ms |
