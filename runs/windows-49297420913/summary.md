## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.54 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
- **Runner**: `INTEL(R) XEON(R) PLATINUM 8573C` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `fast`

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
| `ss-aes256` | **809.3 MB/s (599–1198)** | 391.5 MB/s (184–438) | +106.7% | **1523.0 MB/s (1375–1606)** | 843.4 MB/s (785–920) | +80.6% | 1.38 / 14.55 ms |
| `ss-chacha20` | **546.9 MB/s (434–631)** | 298.3 MB/s (216–409) | +83.3% | **1019.5 MB/s (971–1092)** | 688.4 MB/s (666–708) | +48.1% | 1.39 / 15.36 ms |
| `ss-2022` | **1283.0 MB/s (461–1556)** | 335.5 MB/s (263–455) | +282.4% | **1696.7 MB/s (1595–1934)** | 1394.4 MB/s (1186–1466) | +21.7% | 1.44 / 1.70 ms |
| `vless-plain` | **811.9 MB/s (442–1702)** | 676.7 MB/s (560–804) | +20.0% | **2125.2 MB/s (1423–2901)** | 2237.3 MB/s (1669–2302) | -5.0% | 1.69 / 14.09 ms |
| `vless-tls-vision` | **1073.7 MB/s (957–1164)** | 502.3 MB/s (429–698) | +113.7% | **1244.2 MB/s (1121–1372)** | 973.9 MB/s (912–1003) | +27.8% | 5.12 / 7.72 ms |
| `trojan-tls` | **777.2 MB/s (686–1080)** | 514.6 MB/s (421–664) | +51.0% | **1199.5 MB/s (1100–1459)** | 957.4 MB/s (913–1003) | +25.3% | 4.90 / 13.01 ms |
| `hysteria2` | **235.6 MB/s (210–258)** | 87.8 MB/s (79–106) | +168.1% | **232.4 MB/s (224–249)** | 170.1 MB/s (164–171) | +36.6% | 1.91 / 6.98 ms |
| `snell-v6` | **629.5 MB/s (515–667)** | 339.1 MB/s (275–385) | +85.6% | **877.9 MB/s (840–1017)** | 712.1 MB/s (691–764) | +23.3% | 12.40 / 2.26 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.58 / 13.48 ms | 1.38 / 14.55 ms | - |
| `ss-chacha20` | 0.57 / 14.22 ms | 1.39 / 15.36 ms | - |
| `ss-2022` | 0.59 / 0.76 ms | 1.44 / 1.70 ms | - |
| `vless-plain` | 0.56 / 13.04 ms | 1.69 / 14.09 ms | - |
| `vless-tls-vision` | 3.92 / 6.67 ms | 5.12 / 7.72 ms | 15.51 / 1.46 ms |
| `trojan-tls` | 3.86 / 12.09 ms | 4.90 / 13.01 ms | 15.32 / 1.39 ms |
| `hysteria2` | 0.45 / 5.59 ms | 1.91 / 6.98 ms | - |
| `snell-v6` | 4.93 / 0.78 ms | 12.40 / 2.26 ms | - |
