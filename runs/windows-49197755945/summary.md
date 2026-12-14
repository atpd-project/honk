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
| `ss-aes256` | **766.5 MB/s** | 265.3 MB/s | +188.9% | **1229.5 MB/s** | 542.1 MB/s | +126.8% | 1.64 / 2.26 ms |
| `ss-chacha20` | **491.6 MB/s** | 308.1 MB/s | +59.5% | **755.5 MB/s** | 528.9 MB/s | +42.9% | 1.63 / 2.22 ms |
| `ss-2022` | **961.3 MB/s** | 408.1 MB/s | +135.5% | **1489.6 MB/s** | 1048.5 MB/s | +42.1% | 1.77 / 2.05 ms |
| `vless-plain` | **768.2 MB/s** | 1390.5 MB/s | -44.8% | **1941.6 MB/s** | 1595.7 MB/s | +21.7% | 1.73 / 2.31 ms |
| `vless-tls-vision` | **354.0 MB/s** | 385.4 MB/s | -8.1% | **607.2 MB/s** | 536.7 MB/s | +13.1% | 7.39 / 3.61 ms |
| `trojan-tls` | **444.4 MB/s** | 392.1 MB/s | +13.4% | **848.1 MB/s** | 531.3 MB/s | +59.6% | 7.13 / 3.43 ms |
| `hysteria2` | **120.3 MB/s** | 103.0 MB/s | +16.8% | **138.6 MB/s** | 92.7 MB/s | +49.6% | 1.81 / 2.04 ms |
| `snell-v6` | **369.9 MB/s** | 258.9 MB/s | +42.9% | **521.3 MB/s** | 484.3 MB/s | +7.6% | 2.20 / 2.58 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.71 / 0.82 ms | 1.64 / 2.26 ms | - |
| `ss-chacha20` | 0.72 / 0.92 ms | 1.63 / 2.22 ms | - |
| `ss-2022` | 0.72 / 0.90 ms | 1.77 / 2.05 ms | - |
| `vless-plain` | 0.69 / 1.01 ms | 1.73 / 2.31 ms | - |
| `vless-tls-vision` | 5.94 / 2.11 ms | 7.39 / 3.61 ms | 15.79 / 1.71 ms |
| `trojan-tls` | 5.85 / 2.10 ms | 7.13 / 3.43 ms | 15.69 / 1.65 ms |
| `hysteria2` | 0.47 / 0.53 ms | 1.81 / 2.04 ms | - |
| `snell-v6` | 0.86 / 0.92 ms | 2.20 / 2.58 ms | - |
