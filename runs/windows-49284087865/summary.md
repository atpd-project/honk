## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.56 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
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
| `ss-aes256` | **749.5 MB/s (411–944)** | 316.4 MB/s (252–372) | +136.9% | **1250.2 MB/s (978–1333)** | 534.3 MB/s (523–545) | +134.0% | 1.77 / 2.00 ms |
| `ss-chacha20` | **432.7 MB/s (395–522)** | 324.2 MB/s (271–329) | +33.4% | **901.5 MB/s (810–951)** | 492.1 MB/s (472–513) | +83.2% | 1.60 / 2.16 ms |
| `ss-2022` | **505.7 MB/s (408–1043)** | 481.3 MB/s (383–621) | +5.1% | **1401.5 MB/s (1173–1496)** | 976.0 MB/s (893–1129) | +43.6% | 1.70 / 2.25 ms |
| `vless-plain` | **1096.1 MB/s (911–1854)** | 779.5 MB/s (322–1903) | +40.6% | **2545.7 MB/s (2258–2636)** | 2262.8 MB/s (1784–2299) | +12.5% | 1.69 / 1.98 ms |
| `vless-tls-vision` | **573.9 MB/s (482–672)** | 323.2 MB/s (295–369) | +77.6% | **766.7 MB/s (744–921)** | 525.9 MB/s (284–597) | +45.8% | 7.46 / 3.43 ms |
| `trojan-tls` | **539.5 MB/s (459–703)** | 262.2 MB/s (221–302) | +105.7% | **850.9 MB/s (793–923)** | 477.1 MB/s (341–494) | +78.4% | 7.03 / 3.91 ms |
| `hysteria2` | **127.4 MB/s (121–128)** | 100.4 MB/s (80–110) | +26.9% | **133.9 MB/s (132–136)** | 85.5 MB/s (85–97) | +56.6% | 1.76 / 1.95 ms |
| `snell-v6` | **348.0 MB/s (305–373)** | 261.0 MB/s (234–309) | +33.3% | **488.0 MB/s (438–547)** | 471.4 MB/s (463–492) | +3.5% | 1.87 / 2.63 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.80 / 0.81 ms | 1.77 / 2.00 ms | - |
| `ss-chacha20` | 0.69 / 0.85 ms | 1.60 / 2.16 ms | - |
| `ss-2022` | 0.75 / 0.98 ms | 1.70 / 2.25 ms | - |
| `vless-plain` | 0.69 / 0.82 ms | 1.69 / 1.98 ms | - |
| `vless-tls-vision` | 5.86 / 2.02 ms | 7.46 / 3.43 ms | 15.64 / 1.70 ms |
| `trojan-tls` | 5.66 / 2.40 ms | 7.03 / 3.91 ms | 15.76 / 1.64 ms |
| `hysteria2` | 0.49 / 0.50 ms | 1.76 / 1.95 ms | - |
| `snell-v6` | 0.75 / 0.93 ms | 1.87 / 2.63 ms | - |
