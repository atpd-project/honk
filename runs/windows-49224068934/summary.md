## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.55 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)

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

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **765.6 MB/s (373–1061)** | 322.4 MB/s (210–365) | +137.5% | **1203.6 MB/s (1124–1317)** | 753.1 MB/s (729–815) | +59.8% | 1.47 / 2.33 ms |
| `ss-chacha20` | **679.2 MB/s (615–703)** | 342.5 MB/s (254–354) | +98.3% | **832.4 MB/s (699–899)** | 666.8 MB/s (625–689) | +24.8% | 1.47 / 12.64 ms |
| `ss-2022` | **904.4 MB/s (471–1399)** | 517.0 MB/s (262–543) | +74.9% | **1564.4 MB/s (1166–1637)** | 1255.2 MB/s (998–1514) | +24.6% | 1.70 / 15.33 ms |
| `vless-plain` | **1082.6 MB/s (459–2188)** | 1026.6 MB/s (800–1354) | +5.5% | **2358.7 MB/s (2103–2543)** | 2103.4 MB/s (1993–2164) | +12.1% | 1.91 / 15.57 ms |
| `vless-tls-vision` | **546.0 MB/s (445–702)** | 607.1 MB/s (485–675) | -10.1% | **814.9 MB/s (748–860)** | 893.0 MB/s (803–900) | -8.7% | 5.48 / 15.37 ms |
| `trojan-tls` | **682.9 MB/s (415–872)** | 465.9 MB/s (393–686) | +46.6% | **1127.4 MB/s (1057–1253)** | 941.2 MB/s (830–954) | +19.8% | 10.51 / 14.32 ms |
| `hysteria2` | **202.8 MB/s (175–234)** | 101.3 MB/s (73–109) | +100.3% | **214.7 MB/s (210–215)** | 153.1 MB/s (151–154) | +40.2% | 1.69 / 13.65 ms |
| `snell-v6` | **502.8 MB/s (472–701)** | 382.1 MB/s (350–469) | +31.6% | **804.6 MB/s (738–850)** | 593.3 MB/s (542–609) | +35.6% | 14.21 / 2.40 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.61 / 1.00 ms | 1.47 / 2.33 ms | - |
| `ss-chacha20` | 0.58 / 11.57 ms | 1.47 / 12.64 ms | - |
| `ss-2022` | 0.68 / 14.24 ms | 1.70 / 15.33 ms | - |
| `vless-plain` | 0.73 / 14.53 ms | 1.91 / 15.57 ms | - |
| `vless-tls-vision` | 4.26 / 14.24 ms | 5.48 / 15.37 ms | 15.68 / 1.55 ms |
| `trojan-tls` | 4.28 / 13.23 ms | 10.51 / 14.32 ms | 15.56 / 1.54 ms |
| `hysteria2` | 0.41 / 12.15 ms | 1.69 / 13.65 ms | - |
| `snell-v6` | 12.81 / 0.82 ms | 14.21 / 2.40 ms | - |
