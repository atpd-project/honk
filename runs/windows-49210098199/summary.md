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

1-Stream is the median of 5 downloads, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **1156.2 MB/s (446–1379)** | 425.6 MB/s (351–561) | +171.6% | **1722.0 MB/s** | 749.1 MB/s | +129.9% | 1.11 / 1.66 ms |
| `ss-chacha20` | **716.2 MB/s (463–1036)** | 452.9 MB/s (399–482) | +58.1% | **1191.7 MB/s** | 740.5 MB/s | +60.9% | 1.14 / 1.46 ms |
| `ss-2022` | **1059.3 MB/s (782–1917)** | 557.6 MB/s (339–1026) | +90.0% | **2210.0 MB/s** | 1597.6 MB/s | +38.3% | 1.20 / 1.53 ms |
| `vless-plain` | **2288.4 MB/s (1024–2498)** | 1653.1 MB/s (466–3057) | +38.4% | **3409.6 MB/s** | 2872.7 MB/s | +18.7% | 1.25 / 1.37 ms |
| `vless-tls-vision` | **580.1 MB/s (410–601)** | 453.4 MB/s (401–554) | +28.0% | **767.5 MB/s** | 874.3 MB/s | -12.2% | 4.75 / 2.25 ms |
| `trojan-tls` | **1005.6 MB/s (692–1042)** | 448.7 MB/s (364–565) | +124.1% | **1467.1 MB/s** | 907.0 MB/s | +61.7% | 4.68 / 2.12 ms |
| `hysteria2` | **191.6 MB/s (173–220)** | 70.9 MB/s (65–76) | +170.2% | **219.0 MB/s** | 132.6 MB/s | +65.2% | 1.21 / 1.39 ms |
| `snell-v6` | **643.0 MB/s (442–647)** | 341.4 MB/s (246–474) | +88.4% | **900.9 MB/s** | 726.4 MB/s | +24.0% | 1.43 / 1.68 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.49 / 0.71 ms | 1.11 / 1.66 ms | - |
| `ss-chacha20` | 0.49 / 0.60 ms | 1.14 / 1.46 ms | - |
| `ss-2022` | 0.50 / 0.71 ms | 1.20 / 1.53 ms | - |
| `vless-plain` | 0.47 / 0.59 ms | 1.25 / 1.37 ms | - |
| `vless-tls-vision` | 4.00 / 1.40 ms | 4.75 / 2.25 ms | 13.63 / 1.21 ms |
| `trojan-tls` | 3.95 / 1.35 ms | 4.68 / 2.12 ms | 15.56 / 1.20 ms |
| `hysteria2` | 0.30 / 0.37 ms | 1.21 / 1.39 ms | - |
| `snell-v6` | 0.54 / 0.56 ms | 1.43 / 1.68 ms | - |
