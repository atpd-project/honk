## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.54 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
- **Runner**: `AMD EPYC 9V45 96-Core Processor` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `fast`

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
| `ss-aes256` | **1556.9 MB/s (715–1648)** | 428.7 MB/s (337–507) | +263.2% | **2194.6 MB/s (1938–2505)** | 1101.2 MB/s (977–1117) | +99.3% | 7.40 / 1.31 ms |
| `ss-chacha20` | **759.9 MB/s (448–1141)** | 461.7 MB/s (341–659) | +64.6% | **1532.2 MB/s (1293–1550)** | 969.0 MB/s (932–1019) | +58.1% | 1.07 / 1.71 ms |
| `ss-2022` | **858.5 MB/s (666–2317)** | 534.5 MB/s (313–1102) | +60.6% | **2680.3 MB/s (1034–3026)** | 1761.8 MB/s (1623–2037) | +52.1% | 1.03 / 14.29 ms |
| `vless-plain` | **969.7 MB/s (661–3322)** | 1352.5 MB/s (782–3190) | -28.3% | **3787.6 MB/s (3327–4244)** | 3574.6 MB/s (1491–3744) | +6.0% | 8.00 / 1.32 ms |
| `vless-tls-vision` | **897.8 MB/s (772–1518)** | 504.1 MB/s (501–721) | +78.1% | **1833.0 MB/s (1477–2024)** | 1176.7 MB/s (1067–1217) | +55.8% | 15.16 / 1.92 ms |
| `trojan-tls` | **935.8 MB/s (523–1374)** | 559.0 MB/s (510–751) | +67.4% | **1866.5 MB/s (1698–1992)** | 1233.6 MB/s (1141–1267) | +51.3% | 3.88 / 1.84 ms |
| `hysteria2` | **289.4 MB/s (257–343)** | 30.4 MB/s (28–34) | +852.4% | **320.8 MB/s (309–333)** | 134.4 MB/s (128–144) | +138.7% | 1.03 / 12.95 ms |
| `snell-v6` | **830.8 MB/s (572–860)** | 618.3 MB/s (433–650) | +34.4% | **1075.8 MB/s (969–1118)** | 931.5 MB/s (918–963) | +15.5% | 1.27 / 1.53 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.46 / 0.51 ms | 7.40 / 1.31 ms | - |
| `ss-chacha20` | 0.48 / 0.63 ms | 1.07 / 1.71 ms | - |
| `ss-2022` | 0.39 / 13.34 ms | 1.03 / 14.29 ms | - |
| `vless-plain` | 7.17 / 0.56 ms | 8.00 / 1.32 ms | - |
| `vless-tls-vision` | 13.96 / 1.15 ms | 15.16 / 1.92 ms | 13.74 / 1.14 ms |
| `trojan-tls` | 3.10 / 1.10 ms | 3.88 / 1.84 ms | 15.49 / 0.97 ms |
| `hysteria2` | 0.26 / 11.62 ms | 1.03 / 12.95 ms | - |
| `snell-v6` | 0.48 / 0.52 ms | 1.27 / 1.53 ms | - |
