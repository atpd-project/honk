## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.54 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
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
| `ss-aes256` | **1097.2 MB/s (583–1130)** | 440.4 MB/s (402–540) | +149.1% | **1296.8 MB/s (1222–1322)** | 749.7 MB/s (623–804) | +73.0% | 1.34 / 1.83 ms |
| `ss-chacha20` | **660.2 MB/s (522–871)** | 350.2 MB/s (333–475) | +88.5% | **986.7 MB/s (921–1004)** | 588.9 MB/s (432–664) | +67.5% | 13.31 / 1.82 ms |
| `ss-2022` | **1017.7 MB/s (334–1706)** | 526.3 MB/s (487–738) | +93.4% | **1912.4 MB/s (1818–2040)** | 1127.1 MB/s (1045–1451) | +69.7% | 1.21 / 1.67 ms |
| `vless-plain` | **2395.9 MB/s (2191–2501)** | 1417.6 MB/s (872–2867) | +69.0% | **2853.0 MB/s (2054–3588)** | 2660.3 MB/s (1888–2811) | +7.2% | 1.17 / 1.71 ms |
| `vless-tls-vision` | **708.5 MB/s (328–1045)** | 508.3 MB/s (344–553) | +39.4% | **1042.0 MB/s (845–1200)** | 768.0 MB/s (650–860) | +35.7% | 5.54 / 2.34 ms |
| `trojan-tls` | **698.6 MB/s (653–850)** | 537.0 MB/s (426–557) | +30.1% | **1123.5 MB/s (1033–1281)** | 646.6 MB/s (590–761) | +73.7% | 5.36 / 2.52 ms |
| `hysteria2` | **202.2 MB/s (182–239)** | 134.1 MB/s (112–152) | +50.8% | **218.4 MB/s (216–224)** | 135.8 MB/s (132–137) | +60.8% | 1.48 / 1.59 ms |
| `snell-v6` | **467.5 MB/s (333–614)** | 324.8 MB/s (271–426) | +43.9% | **748.8 MB/s (707–844)** | 489.3 MB/s (462–529) | +53.0% | 1.46 / 2.63 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.59 / 0.72 ms | 1.34 / 1.83 ms | - |
| `ss-chacha20` | 12.23 / 0.72 ms | 13.31 / 1.82 ms | - |
| `ss-2022` | 0.51 / 0.76 ms | 1.21 / 1.67 ms | - |
| `vless-plain` | 0.46 / 0.74 ms | 1.17 / 1.71 ms | - |
| `vless-tls-vision` | 4.31 / 1.43 ms | 5.54 / 2.34 ms | 3.11 / 1.28 ms |
| `trojan-tls` | 4.26 / 1.56 ms | 5.36 / 2.52 ms | 7.53 / 1.34 ms |
| `hysteria2` | 0.38 / 0.44 ms | 1.48 / 1.59 ms | - |
| `snell-v6` | 0.55 / 0.84 ms | 1.46 / 2.63 ms | - |
