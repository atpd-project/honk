## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.53 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)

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
| `ss-aes256` | **1010.1 MB/s** | 333.7 MB/s | +202.7% | **1175.7 MB/s** | 709.2 MB/s | +65.8% | 13.26 / 15.20 ms |
| `ss-chacha20` | **364.9 MB/s** | 328.2 MB/s | +11.2% | **975.6 MB/s** | 635.8 MB/s | +53.4% | 1.56 / 15.59 ms |
| `ss-2022` | **749.2 MB/s** | 318.4 MB/s | +135.3% | **1323.5 MB/s** | 1363.2 MB/s | -2.9% | 13.97 / 14.17 ms |
| `vless-plain` | **457.4 MB/s** | 645.8 MB/s | -29.2% | **2056.2 MB/s** | 1767.8 MB/s | +16.3% | 7.13 / 15.79 ms |
| `vless-tls-vision` | **632.4 MB/s** | 589.7 MB/s | +7.2% | **748.9 MB/s** | 775.7 MB/s | -3.5% | 5.31 / 15.41 ms |
| `trojan-tls` | **476.5 MB/s** | 423.5 MB/s | +12.5% | **1110.9 MB/s** | 806.8 MB/s | +37.7% | 10.42 / 13.93 ms |
| `hysteria2` | **176.3 MB/s** | 136.7 MB/s | +29.0% | **201.1 MB/s** | 148.1 MB/s | +35.9% | 6.92 / 14.22 ms |
| `snell-v6` | **494.4 MB/s** | 362.6 MB/s | +36.3% | **729.9 MB/s** | 677.6 MB/s | +7.7% | 1.91 / 14.03 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 12.40 / 14.07 ms | 13.26 / 15.20 ms | - |
| `ss-chacha20` | 0.70 / 14.49 ms | 1.56 / 15.59 ms | - |
| `ss-2022` | 0.67 / 13.07 ms | 13.97 / 14.17 ms | - |
| `vless-plain` | 6.06 / 14.76 ms | 7.13 / 15.79 ms | - |
| `vless-tls-vision` | 4.24 / 14.21 ms | 5.31 / 15.41 ms | 15.30 / 14.17 ms |
| `trojan-tls` | 9.53 / 12.81 ms | 10.42 / 13.93 ms | 15.80 / 1.83 ms |
| `hysteria2` | 5.57 / 12.84 ms | 6.92 / 14.22 ms | - |
| `snell-v6` | 0.72 / 12.51 ms | 1.91 / 14.03 ms | - |
