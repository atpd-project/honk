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
| `ss-aes256` | **497.3 MB/s (430–629)** | 367.9 MB/s (214–483) | +35.2% | **1227.5 MB/s** | 781.3 MB/s | +57.1% | 6.41 / 12.23 ms |
| `ss-chacha20` | **531.6 MB/s (278–686)** | 310.2 MB/s (285–330) | +71.4% | **959.0 MB/s** | 617.2 MB/s | +55.4% | 1.54 / 2.31 ms |
| `ss-2022` | **992.4 MB/s (560–1223)** | 359.3 MB/s (290–711) | +176.2% | **1164.1 MB/s** | 1211.9 MB/s | -3.9% | 1.83 / 13.86 ms |
| `vless-plain` | **701.3 MB/s (305–1593)** | 798.6 MB/s (399–1926) | -12.2% | **1963.7 MB/s** | 2003.1 MB/s | -2.0% | 14.20 / 15.66 ms |
| `vless-tls-vision` | **450.5 MB/s (434–516)** | 489.6 MB/s (438–523) | -8.0% | **779.8 MB/s** | 827.4 MB/s | -5.7% | 5.62 / 15.42 ms |
| `trojan-tls` | **861.5 MB/s (473–957)** | 490.6 MB/s (396–547) | +75.6% | **1182.1 MB/s** | 854.5 MB/s | +38.3% | 6.13 / 15.49 ms |
| `hysteria2` | **194.1 MB/s (185–217)** | 91.4 MB/s (84–112) | +112.3% | **203.5 MB/s** | 142.5 MB/s | +42.8% | 2.00 / 2.21 ms |
| `snell-v6` | **595.5 MB/s (451–643)** | 374.0 MB/s (322–497) | +59.2% | **663.5 MB/s** | 620.1 MB/s | +7.0% | 13.52 / 15.29 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.68 / 10.98 ms | 6.41 / 12.23 ms | - |
| `ss-chacha20` | 0.64 / 0.90 ms | 1.54 / 2.31 ms | - |
| `ss-2022` | 0.77 / 12.83 ms | 1.83 / 13.86 ms | - |
| `vless-plain` | 12.69 / 14.38 ms | 14.20 / 15.66 ms | - |
| `vless-tls-vision` | 4.56 / 14.21 ms | 5.62 / 15.42 ms | 15.72 / 1.66 ms |
| `trojan-tls` | 4.74 / 14.13 ms | 6.13 / 15.49 ms | 15.61 / 1.68 ms |
| `hysteria2` | 0.55 / 0.60 ms | 2.00 / 2.21 ms | - |
| `snell-v6` | 11.66 / 13.55 ms | 13.52 / 15.29 ms | - |
