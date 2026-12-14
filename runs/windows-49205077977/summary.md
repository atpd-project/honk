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
| `ss-aes256` | **989.4 MB/s** | 392.4 MB/s | +152.2% | **1054.5 MB/s** | 491.9 MB/s | +114.4% | 1.46 / 14.18 ms |
| `ss-chacha20` | **596.8 MB/s** | 309.1 MB/s | +93.1% | **693.8 MB/s** | 491.6 MB/s | +41.1% | 2.65 / 1.90 ms |
| `ss-2022` | **716.9 MB/s** | 578.5 MB/s | +23.9% | **1070.4 MB/s** | 1025.8 MB/s | +4.3% | 1.93 / 12.84 ms |
| `vless-plain` | **868.2 MB/s** | 569.7 MB/s | +52.4% | **1721.2 MB/s** | 1758.7 MB/s | -2.1% | 1.63 / 1.85 ms |
| `vless-tls-vision` | **535.4 MB/s** | 445.9 MB/s | +20.1% | **781.6 MB/s** | 564.6 MB/s | +38.4% | 15.93 / 3.27 ms |
| `trojan-tls` | **519.5 MB/s** | 477.4 MB/s | +8.8% | **1049.0 MB/s** | 712.6 MB/s | +47.2% | 6.94 / 2.81 ms |
| `hysteria2` | **184.3 MB/s** | 158.2 MB/s | +16.5% | **199.6 MB/s** | 147.1 MB/s | +35.7% | 7.29 / 2.23 ms |
| `snell-v6` | **513.6 MB/s** | 327.5 MB/s | +56.8% | **687.6 MB/s** | 480.7 MB/s | +43.0% | 8.36 / 2.49 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.67 / 12.84 ms | 1.46 / 14.18 ms | - |
| `ss-chacha20` | 1.41 / 0.76 ms | 2.65 / 1.90 ms | - |
| `ss-2022` | 1.04 / 11.75 ms | 1.93 / 12.84 ms | - |
| `vless-plain` | 0.64 / 0.73 ms | 1.63 / 1.85 ms | - |
| `vless-tls-vision` | 14.56 / 1.99 ms | 15.93 / 3.27 ms | 15.55 / 2.64 ms |
| `trojan-tls` | 5.60 / 1.74 ms | 6.94 / 2.81 ms | 15.62 / 15.25 ms |
| `hysteria2` | 5.68 / 0.64 ms | 7.29 / 2.23 ms | - |
| `snell-v6` | 7.00 / 0.89 ms | 8.36 / 2.49 ms | - |
