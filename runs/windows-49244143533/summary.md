## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.56 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
- **Runner**: `AMD EPYC 9V74 80-Core Processor` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `mid`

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
| `ss-aes256` | **635.9 MB/s (457–964)** | 366.6 MB/s (310–412) | +73.5% | **1247.7 MB/s (1164–1334)** | 629.4 MB/s (558–641) | +98.3% | 1.43 / 1.95 ms |
| `ss-chacha20` | **597.6 MB/s (432–713)** | 337.6 MB/s (233–347) | +77.0% | **884.4 MB/s (677–1008)** | 569.8 MB/s (467–581) | +55.2% | 1.45 / 1.98 ms |
| `ss-2022` | **1187.5 MB/s (520–1264)** | 372.3 MB/s (245–478) | +218.9% | **1663.6 MB/s (1582–1724)** | 1005.7 MB/s (877–1019) | +65.4% | 1.44 / 1.99 ms |
| `vless-plain` | **803.7 MB/s (606–1085)** | 2137.6 MB/s (948–2336) | -62.4% | **2341.8 MB/s (2229–2698)** | 2566.7 MB/s (2400–2600) | -8.8% | 1.48 / 1.76 ms |
| `vless-tls-vision` | **763.3 MB/s (568–835)** | 439.5 MB/s (430–449) | +73.7% | **898.6 MB/s (782–1016)** | 689.2 MB/s (644–702) | +30.4% | 6.25 / 2.79 ms |
| `trojan-tls` | **650.4 MB/s (470–795)** | 439.2 MB/s (366–446) | +48.1% | **941.5 MB/s (805–1073)** | 720.1 MB/s (686–736) | +30.7% | 6.10 / 3.22 ms |
| `hysteria2` | **156.7 MB/s (139–168)** | 95.6 MB/s (86–108) | +63.9% | **163.0 MB/s (160–167)** | 107.1 MB/s (106–108) | +52.2% | 1.58 / 1.81 ms |
| `snell-v6` | **471.7 MB/s (377–481)** | 321.0 MB/s (247–374) | +46.9% | **572.8 MB/s (527–607)** | 527.1 MB/s (504–565) | +8.7% | 1.70 / 2.25 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.59 / 0.81 ms | 1.43 / 1.95 ms | - |
| `ss-chacha20` | 0.61 / 0.83 ms | 1.45 / 1.98 ms | - |
| `ss-2022` | 0.61 / 0.88 ms | 1.44 / 1.99 ms | - |
| `vless-plain` | 0.60 / 0.74 ms | 1.48 / 1.76 ms | - |
| `vless-tls-vision` | 5.14 / 1.72 ms | 6.25 / 2.79 ms | 14.49 / 1.56 ms |
| `trojan-tls` | 5.08 / 2.06 ms | 6.10 / 3.22 ms | 2.85 / 1.65 ms |
| `hysteria2` | 0.39 / 0.49 ms | 1.58 / 1.81 ms | - |
| `snell-v6` | 0.63 / 0.77 ms | 1.70 / 2.25 ms | - |
