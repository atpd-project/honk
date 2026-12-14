## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.52 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)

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
| `ss-aes256` | **487.3 MB/s** | 515.0 MB/s | -5.4% | **1716.7 MB/s** | 778.1 MB/s | +120.6% | 1.09 / 14.30 ms |
| `ss-chacha20` | **360.4 MB/s** | 359.8 MB/s | +0.2% | **1158.5 MB/s** | 731.7 MB/s | +58.3% | 1.11 / 1.47 ms |
| `ss-2022` | **751.8 MB/s** | 436.5 MB/s | +72.2% | **1866.4 MB/s** | 1370.7 MB/s | +36.2% | 1.28 / 1.65 ms |
| `vless-plain` | **1800.0 MB/s** | 931.7 MB/s | +93.2% | **2571.4 MB/s** | 3000.5 MB/s | -14.3% | 1.18 / 1.37 ms |
| `vless-tls-vision` | **589.0 MB/s** | 567.7 MB/s | +3.8% | **971.7 MB/s** | 857.7 MB/s | +13.3% | 4.95 / 2.17 ms |
| `trojan-tls` | **893.8 MB/s** | 573.2 MB/s | +55.9% | **1297.0 MB/s** | 814.4 MB/s | +59.2% | 5.18 / 2.23 ms |
| `hysteria2` | **200.6 MB/s** | 79.2 MB/s | +153.3% | **201.5 MB/s** | 128.7 MB/s | +56.6% | 1.25 / 1.41 ms |
| `snell-v6` | **602.0 MB/s** | 394.8 MB/s | +52.5% | **790.7 MB/s** | 712.7 MB/s | +10.9% | 1.54 / 1.71 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.46 / 13.12 ms | 1.09 / 14.30 ms | - |
| `ss-chacha20` | 0.48 / 0.60 ms | 1.11 / 1.47 ms | - |
| `ss-2022` | 0.51 / 0.73 ms | 1.28 / 1.65 ms | - |
| `vless-plain` | 0.48 / 0.59 ms | 1.18 / 1.37 ms | - |
| `vless-tls-vision` | 4.15 / 1.36 ms | 4.95 / 2.17 ms | 15.62 / 1.20 ms |
| `trojan-tls` | 4.27 / 1.40 ms | 5.18 / 2.23 ms | 15.64 / 1.17 ms |
| `hysteria2` | 0.32 / 0.38 ms | 1.25 / 1.41 ms | - |
| `snell-v6` | 0.59 / 0.58 ms | 1.54 / 1.71 ms | - |
