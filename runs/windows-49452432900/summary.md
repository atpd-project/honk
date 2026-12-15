## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.66 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
- **Runner**: `INTEL(R) XEON(R) PLATINUM 8573C` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `mid`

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
| `ss-aes256` | **732.8 MB/s (490–1070)** | 375.6 MB/s (287–585) | +95.1% | **1245.4 MB/s (1030–1283)** | 716.7 MB/s (686–754) | +73.8% | 13.44 / 15.16 ms |
| `ss-chacha20` | **679.8 MB/s (449–742)** | 263.9 MB/s (260–369) | +157.6% | **816.7 MB/s (749–898)** | 576.2 MB/s (536–613) | +41.7% | 1.63 / 2.21 ms |
| `ss-2022` | **1033.6 MB/s (428–1441)** | 379.2 MB/s (212–557) | +172.6% | **1464.2 MB/s (1307–1604)** | 1079.0 MB/s (836–1139) | +35.7% | 13.81 / 2.26 ms |
| `vless-plain` | **1240.9 MB/s (972–1952)** | 941.1 MB/s (537–1625) | +31.8% | **2022.3 MB/s (1825–2514)** | 1729.8 MB/s (1399–2023) | +16.9% | 14.71 / 13.91 ms |
| `vless-tls-vision` | **970.4 MB/s (538–1109)** | 488.2 MB/s (369–497) | +98.8% | **1316.1 MB/s (1131–1360)** | 738.4 MB/s (703–813) | +78.2% | 6.55 / 15.00 ms |
| `trojan-tls` | **1031.3 MB/s (720–1189)** | 471.7 MB/s (358–525) | +118.6% | **1361.5 MB/s (1193–1448)** | 800.8 MB/s (778–820) | +70.0% | 16.07 / 13.24 ms |
| `hysteria2` | **198.5 MB/s (192–218)** | 92.1 MB/s (87–107) | +115.5% | **225.4 MB/s (219–228)** | 138.3 MB/s (134–140) | +63.0% | 12.18 / 13.75 ms |
| `snell-v6` | **560.5 MB/s (550–565)** | 411.1 MB/s (328–472) | +36.4% | **677.2 MB/s (635–819)** | 657.0 MB/s (567–666) | +3.1% | 2.10 / 14.09 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 6.36 / 14.08 ms | 13.44 / 15.16 ms | - |
| `ss-chacha20` | 0.70 / 0.87 ms | 1.63 / 2.21 ms | - |
| `ss-2022` | 5.95 / 1.03 ms | 13.81 / 2.26 ms | - |
| `vless-plain` | 13.64 / 12.83 ms | 14.71 / 13.91 ms | - |
| `vless-tls-vision` | 4.78 / 13.78 ms | 6.55 / 15.00 ms | 15.61 / 1.67 ms |
| `trojan-tls` | 14.93 / 12.06 ms | 16.07 / 13.24 ms | 15.76 / 1.70 ms |
| `hysteria2` | 10.87 / 12.23 ms | 12.18 / 13.75 ms | - |
| `snell-v6` | 0.81 / 12.40 ms | 2.10 / 14.09 ms | - |
