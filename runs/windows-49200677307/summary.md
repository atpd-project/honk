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
| `ss-aes256` | **800.1 MB/s** | 519.3 MB/s | +54.1% | **1306.8 MB/s** | 671.0 MB/s | +94.8% | 12.52 / 13.75 ms |
| `ss-chacha20` | **773.5 MB/s** | 252.4 MB/s | +206.5% | **946.2 MB/s** | 705.3 MB/s | +34.2% | 14.36 / 1.80 ms |
| `ss-2022` | **647.7 MB/s** | 421.5 MB/s | +53.7% | **1316.8 MB/s** | 1177.8 MB/s | +11.8% | 14.70 / 14.69 ms |
| `vless-plain` | **582.5 MB/s** | 858.9 MB/s | -32.2% | **1436.3 MB/s** | 1635.7 MB/s | -12.2% | 13.84 / 12.67 ms |
| `vless-tls-vision` | **550.6 MB/s** | 670.5 MB/s | -17.9% | **894.7 MB/s** | 682.3 MB/s | +31.1% | 15.29 / 3.00 ms |
| `trojan-tls` | **826.6 MB/s** | 613.0 MB/s | +34.9% | **1347.5 MB/s** | 638.7 MB/s | +111.0% | 4.85 / 12.91 ms |
| `hysteria2` | **232.0 MB/s** | 156.1 MB/s | +48.6% | **231.1 MB/s** | 162.8 MB/s | +41.9% | 7.66 / 1.89 ms |
| `snell-v6` | **630.9 MB/s** | 363.3 MB/s | +73.7% | **685.3 MB/s** | 552.5 MB/s | +24.0% | 14.05 / 2.20 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 11.80 / 12.55 ms | 12.52 / 13.75 ms | - |
| `ss-chacha20` | 12.31 / 0.75 ms | 14.36 / 1.80 ms | - |
| `ss-2022` | 11.45 / 13.76 ms | 14.70 / 14.69 ms | - |
| `vless-plain` | 11.53 / 11.65 ms | 13.84 / 12.67 ms | - |
| `vless-tls-vision` | 14.26 / 1.80 ms | 15.29 / 3.00 ms | 15.61 / 15.33 ms |
| `trojan-tls` | 3.88 / 11.79 ms | 4.85 / 12.91 ms | 15.68 / 14.29 ms |
| `hysteria2` | 6.29 / 0.59 ms | 7.66 / 1.89 ms | - |
| `snell-v6` | 13.00 / 0.79 ms | 14.05 / 2.20 ms | - |
