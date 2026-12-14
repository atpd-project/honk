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
| `ss-aes256` | **2003.4 MB/s (298–2183)** | 499.4 MB/s (346–582) | +301.2% | **2068.0 MB/s (1954–2331)** | 1103.2 MB/s (1060–1137) | +87.5% | 0.92 / 1.14 ms |
| `ss-chacha20` | **604.6 MB/s (461–829)** | 446.0 MB/s (346–607) | +35.6% | **1417.1 MB/s (1242–1688)** | 980.8 MB/s (873–1007) | +44.5% | 15.09 / 1.28 ms |
| `ss-2022` | **1340.2 MB/s (296–2739)** | 980.3 MB/s (725–1099) | +36.7% | **2974.5 MB/s (2525–3080)** | 1712.6 MB/s (1390–2126) | +73.7% | 0.94 / 14.63 ms |
| `vless-plain` | **1022.0 MB/s (983–1924)** | 1111.1 MB/s (978–2314) | -8.0% | **3198.1 MB/s (2518–4352)** | 3573.2 MB/s (1769–3766) | -10.5% | 0.96 / 1.07 ms |
| `vless-tls-vision` | **712.1 MB/s (447–897)** | 808.2 MB/s (502–838) | -11.9% | **1298.8 MB/s (1170–1643)** | 959.7 MB/s (912–999) | +35.3% | 15.35 / 1.96 ms |
| `trojan-tls` | **948.7 MB/s (554–1513)** | 774.8 MB/s (414–820) | +22.4% | **1881.1 MB/s (1605–2200)** | 1253.1 MB/s (1195–1303) | +50.1% | 3.61 / 1.63 ms |
| `hysteria2` | **261.2 MB/s (215–265)** | 35.0 MB/s (25–37) | +645.8% | **328.3 MB/s (320–337)** | 139.9 MB/s (122–142) | +134.7% | 1.07 / 1.19 ms |
| `snell-v6` | **659.1 MB/s (509–690)** | 519.6 MB/s (331–662) | +26.8% | **1046.6 MB/s (944–1274)** | 967.0 MB/s (909–1007) | +8.2% | 1.21 / 1.44 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.38 / 0.45 ms | 0.92 / 1.14 ms | - |
| `ss-chacha20` | 6.47 / 0.50 ms | 15.09 / 1.28 ms | - |
| `ss-2022` | 0.40 / 13.89 ms | 0.94 / 14.63 ms | - |
| `vless-plain` | 0.39 / 0.44 ms | 0.96 / 1.07 ms | - |
| `vless-tls-vision` | 13.05 / 1.14 ms | 15.35 / 1.96 ms | 2.02 / 7.31 ms |
| `trojan-tls` | 2.81 / 1.00 ms | 3.61 / 1.63 ms | 1.61 / 1.15 ms |
| `hysteria2` | 0.29 / 0.33 ms | 1.07 / 1.19 ms | - |
| `snell-v6` | 0.46 / 0.47 ms | 1.21 / 1.44 ms | - |
