## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.45 MiB` | **sing-box.exe**: `78.78 MiB` (`sing-box version 1.14.9`)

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
| `ss-aes256` | **687.9 MB/s** | 418.5 MB/s | +64.4% | **1319.6 MB/s** | 859.0 MB/s | +53.6% | 15.45 / 1.84 ms |
| `ss-chacha20` | **511.4 MB/s** | 264.1 MB/s | +93.6% | **915.9 MB/s** | 747.9 MB/s | +22.5% | 14.79 / 7.20 ms |
| `ss-2022` | **488.5 MB/s** | 419.1 MB/s | +16.6% | **1425.3 MB/s** | 1371.5 MB/s | +3.9% | 14.79 / 13.73 ms |
| `vless-plain` | **820.5 MB/s** | 478.9 MB/s | +71.3% | **1721.4 MB/s** | 2015.9 MB/s | -14.6% | 15.85 / 14.47 ms |
| `vless-tls-vision` | **659.4 MB/s** | 430.9 MB/s | +53.0% | **1064.7 MB/s** | 991.7 MB/s | +7.4% | 15.82 / 15.43 ms |
| `trojan-tls` | **1093.4 MB/s** | 669.4 MB/s | +63.3% | **1452.1 MB/s** | 973.0 MB/s | +49.2% | 9.88 / 15.15 ms |
| `hysteria2` | **216.6 MB/s** | 106.9 MB/s | +102.6% | **220.8 MB/s** | 172.5 MB/s | +28.0% | 13.90 / 14.35 ms |
