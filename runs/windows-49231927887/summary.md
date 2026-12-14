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
| `ss-aes256` | **797.9 MB/s (343–925)** | 306.2 MB/s (271–364) | +160.6% | **1174.8 MB/s (997–1231)** | 561.5 MB/s (533–570) | +109.2% | 1.56 / 1.88 ms |
| `ss-chacha20` | **688.5 MB/s (451–722)** | 304.1 MB/s (296–347) | +126.4% | **850.9 MB/s (816–1011)** | 515.3 MB/s (488–526) | +65.1% | 1.58 / 1.88 ms |
| `ss-2022` | **1239.4 MB/s (868–1320)** | 524.0 MB/s (411–606) | +136.5% | **1359.5 MB/s (1128–1611)** | 1043.5 MB/s (824–1193) | +30.3% | 1.64 / 1.86 ms |
| `vless-plain` | **1722.4 MB/s (1116–1834)** | 1014.6 MB/s (591–1831) | +69.8% | **1935.9 MB/s (1718–2349)** | 2131.1 MB/s (1934–2466) | -9.2% | 1.72 / 1.85 ms |
| `vless-tls-vision` | **730.0 MB/s (368–782)** | 383.1 MB/s (356–389) | +90.6% | **889.9 MB/s (781–929)** | 617.9 MB/s (584–641) | +44.0% | 6.67 / 2.83 ms |
| `trojan-tls` | **690.2 MB/s (623–808)** | 356.5 MB/s (321–407) | +93.6% | **815.3 MB/s (740–999)** | 635.9 MB/s (619–657) | +28.2% | 6.41 / 2.83 ms |
| `hysteria2` | **128.4 MB/s (120–131)** | 88.0 MB/s (83–92) | +45.8% | **133.3 MB/s (114–137)** | 100.2 MB/s (87–101) | +33.0% | 1.87 / 1.91 ms |
| `snell-v6` | **384.1 MB/s (336–403)** | 320.3 MB/s (251–322) | +19.9% | **512.4 MB/s (506–551)** | 490.9 MB/s (458–500) | +4.4% | 1.79 / 2.35 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.68 / 0.75 ms | 1.56 / 1.88 ms | - |
| `ss-chacha20` | 0.69 / 0.75 ms | 1.58 / 1.88 ms | - |
| `ss-2022` | 0.70 / 0.86 ms | 1.64 / 1.86 ms | - |
| `vless-plain` | 0.69 / 0.78 ms | 1.72 / 1.85 ms | - |
| `vless-tls-vision` | 5.48 / 1.73 ms | 6.67 / 2.83 ms | 13.10 / 1.58 ms |
| `trojan-tls` | 5.32 / 1.80 ms | 6.41 / 2.83 ms | 13.22 / 1.58 ms |
| `hysteria2` | 0.50 / 0.49 ms | 1.87 / 1.91 ms | - |
| `snell-v6` | 0.71 / 0.80 ms | 1.79 / 2.35 ms | - |
