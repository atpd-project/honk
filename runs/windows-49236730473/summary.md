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
| `ss-aes256` | **892.1 MB/s (659–910)** | 331.8 MB/s (272–346) | +168.9% | **1141.5 MB/s (824–1366)** | 551.6 MB/s (516–557) | +106.9% | 1.55 / 1.97 ms |
| `ss-chacha20` | **381.5 MB/s (315–736)** | 267.5 MB/s (227–370) | +42.6% | **939.9 MB/s (704–1077)** | 494.4 MB/s (486–515) | +90.1% | 1.53 / 2.05 ms |
| `ss-2022` | **1160.5 MB/s (740–1342)** | 527.5 MB/s (416–621) | +120.0% | **1503.5 MB/s (1371–1637)** | 1107.1 MB/s (1000–1171) | +35.8% | 1.64 / 1.92 ms |
| `vless-plain` | **1757.8 MB/s (737–1940)** | 1400.9 MB/s (606–1789) | +25.5% | **2227.8 MB/s (1363–2767)** | 2093.3 MB/s (1570–2346) | +6.4% | 1.56 / 1.89 ms |
| `vless-tls-vision` | **704.3 MB/s (480–813)** | 370.6 MB/s (323–382) | +90.0% | **885.4 MB/s (833–902)** | 582.3 MB/s (540–625) | +52.1% | 6.76 / 2.91 ms |
| `trojan-tls` | **552.4 MB/s (401–671)** | 335.5 MB/s (315–396) | +64.7% | **832.4 MB/s (762–910)** | 634.7 MB/s (601–644) | +31.2% | 6.58 / 2.86 ms |
| `hysteria2` | **130.6 MB/s (118–139)** | 90.0 MB/s (87–93) | +45.1% | **134.1 MB/s (133–135)** | 98.9 MB/s (86–100) | +35.6% | 1.82 / 1.93 ms |
| `snell-v6` | **378.4 MB/s (344–404)** | 259.4 MB/s (236–328) | +45.9% | **493.9 MB/s (422–530)** | 475.0 MB/s (456–480) | +4.0% | 1.89 / 2.44 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.66 / 0.75 ms | 1.55 / 1.97 ms | - |
| `ss-chacha20` | 0.68 / 0.81 ms | 1.53 / 2.05 ms | - |
| `ss-2022` | 0.69 / 0.87 ms | 1.64 / 1.92 ms | - |
| `vless-plain` | 0.63 / 0.79 ms | 1.56 / 1.89 ms | - |
| `vless-tls-vision` | 5.52 / 1.76 ms | 6.76 / 2.91 ms | 15.17 / 1.72 ms |
| `trojan-tls` | 5.44 / 1.78 ms | 6.58 / 2.86 ms | 15.75 / 1.59 ms |
| `hysteria2` | 0.48 / 0.51 ms | 1.82 / 1.93 ms | - |
| `snell-v6` | 0.75 / 0.88 ms | 1.89 / 2.44 ms | - |
