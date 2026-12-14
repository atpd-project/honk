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

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **572.8 MB/s (525–846)** | 322.6 MB/s (279–350) | +77.5% | **1176.5 MB/s (1026–1299)** | 554.1 MB/s (498–561) | +112.3% | 1.57 / 1.96 ms |
| `ss-chacha20` | **697.7 MB/s (636–705)** | 300.6 MB/s (298–349) | +132.1% | **1001.4 MB/s (923–1077)** | 489.9 MB/s (476–517) | +104.4% | 1.56 / 2.20 ms |
| `ss-2022` | **835.3 MB/s (422–1330)** | 504.0 MB/s (326–606) | +65.7% | **1346.0 MB/s (1123–1610)** | 912.5 MB/s (749–959) | +47.5% | 1.64 / 2.11 ms |
| `vless-plain` | **1076.5 MB/s (622–1685)** | 718.5 MB/s (510–1171) | +49.8% | **2102.6 MB/s (2007–2557)** | 2328.3 MB/s (1998–2412) | -9.7% | 1.53 / 1.90 ms |
| `vless-tls-vision` | **366.6 MB/s (336–383)** | 374.5 MB/s (364–393) | -2.1% | **453.3 MB/s (408–613)** | 600.6 MB/s (555–617) | -24.5% | 6.60 / 3.00 ms |
| `trojan-tls` | **569.7 MB/s (420–651)** | 331.9 MB/s (290–386) | +71.6% | **848.5 MB/s (823–894)** | 601.3 MB/s (585–641) | +41.1% | 6.50 / 2.85 ms |
| `hysteria2` | **127.1 MB/s (121–141)** | 92.2 MB/s (89–96) | +37.8% | **136.8 MB/s (134–138)** | 84.4 MB/s (84–86) | +62.1% | 1.72 / 1.91 ms |
| `snell-v6` | **391.1 MB/s (336–403)** | 258.1 MB/s (213–315) | +51.6% | **509.2 MB/s (436–560)** | 473.4 MB/s (462–493) | +7.6% | 1.86 / 2.42 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.69 / 0.78 ms | 1.57 / 1.96 ms | - |
| `ss-chacha20` | 0.66 / 0.89 ms | 1.56 / 2.20 ms | - |
| `ss-2022` | 0.68 / 0.97 ms | 1.64 / 2.11 ms | - |
| `vless-plain` | 0.62 / 0.80 ms | 1.53 / 1.90 ms | - |
| `vless-tls-vision` | 5.45 / 1.81 ms | 6.60 / 3.00 ms | 14.77 / 1.57 ms |
| `trojan-tls` | 5.49 / 1.78 ms | 6.50 / 2.85 ms | 15.47 / 1.63 ms |
| `hysteria2` | 0.51 / 0.50 ms | 1.72 / 1.91 ms | - |
| `snell-v6` | 0.73 / 0.86 ms | 1.86 / 2.42 ms | - |
