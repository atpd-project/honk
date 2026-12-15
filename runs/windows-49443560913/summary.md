## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.65 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
- **Runner**: `AMD EPYC 9V74 80-Core Processor` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `fast`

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
| `ss-aes256` | **730.1 MB/s (692–1349)** | 438.3 MB/s (318–570) | +66.6% | **1775.3 MB/s (1653–1810)** | 768.7 MB/s (758–814) | +130.9% | 1.13 / 1.49 ms |
| `ss-chacha20` | **786.3 MB/s (509–1096)** | 362.2 MB/s (298–424) | +117.1% | **1312.7 MB/s (1179–1430)** | 690.0 MB/s (658–750) | +90.2% | 1.11 / 14.30 ms |
| `ss-2022` | **1044.8 MB/s (551–1700)** | 464.1 MB/s (361–606) | +125.1% | **2395.5 MB/s (2055–2447)** | 1445.5 MB/s (1167–1552) | +65.7% | 1.18 / 1.53 ms |
| `vless-plain` | **1754.5 MB/s (1226–3144)** | 1111.2 MB/s (657–2674) | +57.9% | **3400.8 MB/s (2834–3606)** | 3040.4 MB/s (2362–3136) | +11.9% | 1.14 / 1.38 ms |
| `vless-tls-vision` | **1315.7 MB/s (680–1343)** | 447.7 MB/s (417–526) | +193.9% | **1752.1 MB/s (1598–1927)** | 854.1 MB/s (754–873) | +105.1% | 5.46 / 2.17 ms |
| `trojan-tls` | **859.0 MB/s (435–1209)** | 546.4 MB/s (456–573) | +57.2% | **1734.6 MB/s (1222–1920)** | 904.0 MB/s (850–932) | +91.9% | 5.04 / 2.19 ms |
| `hysteria2` | **237.3 MB/s (197–255)** | 61.8 MB/s (58–71) | +284.2% | **245.4 MB/s (237–247)** | 132.9 MB/s (131–147) | +84.6% | 1.38 / 1.52 ms |
| `snell-v6` | **594.0 MB/s (492–607)** | 379.4 MB/s (346–418) | +56.6% | **801.6 MB/s (784–892)** | 725.7 MB/s (657–743) | +10.5% | 1.70 / 1.73 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.49 / 0.59 ms | 1.13 / 1.49 ms | - |
| `ss-chacha20` | 0.49 / 13.03 ms | 1.11 / 14.30 ms | - |
| `ss-2022` | 0.50 / 0.70 ms | 1.18 / 1.53 ms | - |
| `vless-plain` | 0.46 / 0.58 ms | 1.14 / 1.38 ms | - |
| `vless-tls-vision` | 4.33 / 1.34 ms | 5.46 / 2.17 ms | 15.73 / 1.24 ms |
| `trojan-tls` | 4.19 / 1.36 ms | 5.04 / 2.19 ms | 15.72 / 1.21 ms |
| `hysteria2` | 0.36 / 0.44 ms | 1.38 / 1.52 ms | - |
| `snell-v6` | 0.71 / 0.58 ms | 1.70 / 1.73 ms | - |
