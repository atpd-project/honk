## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.56 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
- **Runner**: `AMD EPYC 9V74 80-Core Processor` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `fast`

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
| `ss-aes256` | **1276.6 MB/s (576–1307)** | 429.2 MB/s (294–495) | +197.4% | **1829.4 MB/s (1691–2101)** | 657.3 MB/s (593–701) | +178.3% | 1.10 / 1.59 ms |
| `ss-chacha20` | **689.5 MB/s (487–1035)** | 336.7 MB/s (274–375) | +104.8% | **1255.4 MB/s (1127–1273)** | 695.6 MB/s (428–746) | +80.5% | 1.13 / 1.38 ms |
| `ss-2022` | **1072.0 MB/s (683–1947)** | 554.0 MB/s (345–782) | +93.5% | **1868.2 MB/s (1734–2248)** | 1528.8 MB/s (1115–1573) | +22.2% | 1.12 / 1.81 ms |
| `vless-plain` | **1259.0 MB/s (717–2945)** | 3082.8 MB/s (2312–3182) | -59.2% | **3066.8 MB/s (2695–3594)** | 2966.3 MB/s (2357–3107) | +3.4% | 1.27 / 1.34 ms |
| `vless-tls-vision` | **642.4 MB/s (578–707)** | 540.2 MB/s (523–559) | +18.9% | **1274.5 MB/s (1096–1368)** | 853.4 MB/s (785–884) | +49.3% | 20.34 / 2.24 ms |
| `trojan-tls` | **747.1 MB/s (617–924)** | 555.3 MB/s (433–646) | +34.5% | **1289.1 MB/s (1069–1441)** | 901.1 MB/s (825–929) | +43.1% | 4.92 / 2.23 ms |
| `hysteria2` | **209.4 MB/s (201–226)** | 74.9 MB/s (68–83) | +179.8% | **216.6 MB/s (213–217)** | 133.4 MB/s (132–135) | +62.3% | 1.23 / 1.37 ms |
| `snell-v6` | **497.5 MB/s (409–623)** | 351.2 MB/s (203–403) | +41.6% | **801.5 MB/s (685–863)** | 714.5 MB/s (676–735) | +12.2% | 1.33 / 1.73 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.49 / 0.65 ms | 1.10 / 1.59 ms | - |
| `ss-chacha20` | 0.47 / 0.59 ms | 1.13 / 1.38 ms | - |
| `ss-2022` | 0.47 / 0.81 ms | 1.12 / 1.81 ms | - |
| `vless-plain` | 0.51 / 0.57 ms | 1.27 / 1.34 ms | - |
| `vless-tls-vision` | 14.49 / 1.39 ms | 20.34 / 2.24 ms | 15.64 / 1.23 ms |
| `trojan-tls` | 4.01 / 1.39 ms | 4.92 / 2.23 ms | 14.63 / 1.17 ms |
| `hysteria2` | 0.30 / 0.36 ms | 1.23 / 1.37 ms | - |
| `snell-v6` | 0.50 / 0.58 ms | 1.33 / 1.73 ms | - |
