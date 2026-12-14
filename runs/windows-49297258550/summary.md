## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.54 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
- **Runner**: `AMD EPYC 9V45 96-Core Processor` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `fast`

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
| `ss-aes256` | **1158.3 MB/s (923–1924)** | 457.6 MB/s (378–607) | +153.1% | **2113.2 MB/s (1584–2405)** | 1075.9 MB/s (990–1133) | +96.4% | 0.93 / 1.32 ms |
| `ss-chacha20` | **673.3 MB/s (507–767)** | 501.1 MB/s (404–531) | +34.4% | **1587.0 MB/s (1409–1878)** | 1000.0 MB/s (889–1013) | +58.7% | 1.14 / 14.16 ms |
| `ss-2022` | **997.0 MB/s (774–2531)** | 471.7 MB/s (295–1044) | +111.4% | **2426.4 MB/s (1626–3057)** | 1675.8 MB/s (820–1922) | +44.8% | 15.47 / 15.47 ms |
| `vless-plain` | **1442.7 MB/s (712–3155)** | 777.1 MB/s (263–1417) | +85.7% | **3142.8 MB/s (2664–3746)** | 2813.8 MB/s (1609–3821) | +11.7% | 0.91 / 1.17 ms |
| `vless-tls-vision` | **909.9 MB/s (661–1401)** | 690.8 MB/s (406–751) | +31.7% | **1744.3 MB/s (1559–2093)** | 1183.6 MB/s (1155–1276) | +47.4% | 4.36 / 13.31 ms |
| `trojan-tls` | **713.4 MB/s (508–1036)** | 632.5 MB/s (457–772) | +12.8% | **1743.7 MB/s (1304–2080)** | 1233.5 MB/s (1171–1241) | +41.4% | 15.42 / 2.24 ms |
| `hysteria2` | **299.0 MB/s (283–343)** | 30.5 MB/s (27–35) | +881.3% | **359.0 MB/s (352–364)** | 138.6 MB/s (128–144) | +159.1% | 1.62 / 15.44 ms |
| `snell-v6` | **699.4 MB/s (535–904)** | 452.7 MB/s (343–648) | +54.5% | **1166.9 MB/s (1101–1213)** | 966.1 MB/s (937–1010) | +20.8% | 13.52 / 1.65 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.41 / 0.53 ms | 0.93 / 1.32 ms | - |
| `ss-chacha20` | 0.48 / 13.06 ms | 1.14 / 14.16 ms | - |
| `ss-2022` | 14.55 / 14.49 ms | 15.47 / 15.47 ms | - |
| `vless-plain` | 0.36 / 0.49 ms | 0.91 / 1.17 ms | - |
| `vless-tls-vision` | 3.44 / 12.27 ms | 4.36 / 13.31 ms | 15.40 / 1.04 ms |
| `trojan-tls` | 14.47 / 1.27 ms | 15.42 / 2.24 ms | 15.32 / 0.97 ms |
| `hysteria2` | 0.46 / 13.95 ms | 1.62 / 15.44 ms | - |
| `snell-v6` | 12.74 / 0.54 ms | 13.52 / 1.65 ms | - |
