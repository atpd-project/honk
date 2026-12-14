## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.55 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
- **Runner**: `AMD EPYC 7763 64-Core Processor` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `mid`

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
| `ss-aes256` | **861.5 MB/s (513–946)** | 338.4 MB/s (332–383) | +154.6% | **1166.5 MB/s (1138–1292)** | 548.3 MB/s (521–573) | +112.7% | 1.57 / 1.97 ms |
| `ss-chacha20` | **769.0 MB/s (718–790)** | 286.7 MB/s (198–336) | +168.2% | **1005.8 MB/s (786–1048)** | 517.6 MB/s (490–528) | +94.3% | 1.59 / 2.10 ms |
| `ss-2022` | **892.6 MB/s (580–1366)** | 488.6 MB/s (375–564) | +82.7% | **1570.6 MB/s (1013–1614)** | 1118.6 MB/s (1034–1226) | +40.4% | 1.66 / 2.15 ms |
| `vless-plain` | **1817.1 MB/s (619–2424)** | 705.1 MB/s (474–713) | +157.7% | **2473.0 MB/s (2346–3117)** | 1907.6 MB/s (1244–2033) | +29.6% | 1.73 / 2.14 ms |
| `vless-tls-vision` | **637.6 MB/s (499–1026)** | 352.1 MB/s (297–369) | +81.1% | **1104.5 MB/s (1042–1155)** | 566.1 MB/s (514–620) | +95.1% | 7.05 / 3.01 ms |
| `trojan-tls` | **582.3 MB/s (493–807)** | 338.8 MB/s (295–394) | +71.9% | **1086.0 MB/s (968–1275)** | 609.5 MB/s (578–640) | +78.2% | 6.86 / 2.91 ms |
| `hysteria2` | **140.7 MB/s (133–150)** | 92.1 MB/s (90–99) | +52.8% | **152.2 MB/s (148–155)** | 86.8 MB/s (86–88) | +75.5% | 1.66 / 2.05 ms |
| `snell-v6` | **296.1 MB/s (264–319)** | 259.5 MB/s (244–296) | +14.1% | **485.8 MB/s (438–526)** | 480.1 MB/s (452–507) | +1.2% | 1.85 / 2.46 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.71 / 0.80 ms | 1.57 / 1.97 ms | - |
| `ss-chacha20` | 0.70 / 0.79 ms | 1.59 / 2.10 ms | - |
| `ss-2022` | 0.74 / 0.97 ms | 1.66 / 2.15 ms | - |
| `vless-plain` | 0.67 / 0.91 ms | 1.73 / 2.14 ms | - |
| `vless-tls-vision` | 5.77 / 1.83 ms | 7.05 / 3.01 ms | 15.44 / 1.66 ms |
| `trojan-tls` | 5.67 / 1.80 ms | 6.86 / 2.91 ms | 15.73 / 1.63 ms |
| `hysteria2` | 0.46 / 0.57 ms | 1.66 / 2.05 ms | - |
| `snell-v6` | 0.73 / 0.85 ms | 1.85 / 2.46 ms | - |
