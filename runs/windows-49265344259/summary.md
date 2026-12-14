## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.54 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
- **Runner**: `Intel(R) Xeon(R) 6973P-C` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `mid`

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
| `ss-aes256` | **713.6 MB/s (420–829)** | 358.1 MB/s (271–440) | +99.3% | **1249.0 MB/s (1109–1417)** | 821.5 MB/s (764–859) | +52.0% | 13.77 / 12.23 ms |
| `ss-chacha20` | **548.3 MB/s (433–654)** | 430.8 MB/s (309–492) | +27.3% | **996.9 MB/s (947–1003)** | 662.9 MB/s (530–694) | +50.4% | 14.03 / 15.21 ms |
| `ss-2022` | **791.6 MB/s (212–1465)** | 440.5 MB/s (290–483) | +79.7% | **1611.9 MB/s (1366–1641)** | 1103.2 MB/s (873–1260) | +46.1% | 1.58 / 14.92 ms |
| `vless-plain` | **579.1 MB/s (419–940)** | 1090.6 MB/s (664–1241) | -46.9% | **2145.1 MB/s (1629–2664)** | 2133.2 MB/s (1538–2321) | +0.6% | 1.53 / 13.93 ms |
| `vless-tls-vision` | **811.2 MB/s (712–1226)** | 488.3 MB/s (446–586) | +66.1% | **1227.0 MB/s (1166–1266)** | 896.3 MB/s (843–930) | +36.9% | 5.03 / 14.93 ms |
| `trojan-tls` | **820.9 MB/s (586–1077)** | 663.6 MB/s (491–753) | +23.7% | **1156.8 MB/s (815–1208)** | 895.9 MB/s (865–907) | +29.1% | 15.76 / 12.69 ms |
| `hysteria2` | **235.5 MB/s (213–251)** | 93.2 MB/s (75–101) | +152.6% | **240.2 MB/s (239–250)** | 160.8 MB/s (159–163) | +49.4% | 1.95 / 6.95 ms |
| `snell-v6` | **500.8 MB/s (330–692)** | 354.9 MB/s (290–399) | +41.1% | **771.6 MB/s (712–867)** | 722.2 MB/s (683–761) | +6.8% | 11.44 / 2.30 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.72 / 11.13 ms | 13.77 / 12.23 ms | - |
| `ss-chacha20` | 13.16 / 14.15 ms | 14.03 / 15.21 ms | - |
| `ss-2022` | 0.66 / 13.85 ms | 1.58 / 14.92 ms | - |
| `vless-plain` | 0.61 / 12.94 ms | 1.53 / 13.93 ms | - |
| `vless-tls-vision` | 3.81 / 13.89 ms | 5.03 / 14.93 ms | 15.76 / 12.90 ms |
| `trojan-tls` | 14.61 / 11.68 ms | 15.76 / 12.69 ms | 15.73 / 13.80 ms |
| `hysteria2` | 0.54 / 5.45 ms | 1.95 / 6.95 ms | - |
| `snell-v6` | 0.72 / 0.83 ms | 11.44 / 2.30 ms | - |
