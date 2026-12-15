## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.66 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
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

### 2. Windows Client Speed Comparison (`honk.exe` vs `sing-box.exe` client, `shared sing-box backend`)

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **695.2 MB/s (463–870)** | 438.6 MB/s (404–592) | +58.5% | **879.0 MB/s (829–905)** | 853.6 MB/s (795–884) | +3.0% | 1.26 / 1.44 ms |
| `ss-chacha20` | **585.0 MB/s (558–805)** | 345.4 MB/s (255–377) | +69.4% | **795.4 MB/s (756–831)** | 772.1 MB/s (729–788) | +3.0% | 1.26 / 1.39 ms |
| `ss-2022` | **857.4 MB/s (744–1048)** | 647.6 MB/s (453–743) | +32.4% | **1406.1 MB/s (1267–1446)** | 1548.6 MB/s (1393–1687) | -9.2% | 1.39 / 1.51 ms |
| `vless-plain` | **1057.8 MB/s (760–2081)** | 826.9 MB/s (643–2759) | +27.9% | **2594.4 MB/s (2403–2926)** | 2704.7 MB/s (1724–3269) | -4.1% | 1.40 / 6.63 ms |
| `vless-tls-vision` | **792.3 MB/s (561–813)** | 402.4 MB/s (377–556) | +96.9% | **967.5 MB/s (937–982)** | 883.3 MB/s (737–964) | +9.5% | 3.73 / 2.18 ms |
| `trojan-tls` | **813.0 MB/s (695–926)** | 571.5 MB/s (466–640) | +42.3% | **1091.3 MB/s (996–1106)** | 887.2 MB/s (833–992) | +23.0% | 3.65 / 2.25 ms |
| `hysteria2` | **107.5 MB/s (77–120)** | 65.3 MB/s (62–77) | +64.6% | **85.7 MB/s (82–86)** | 141.6 MB/s (140–143) | -39.4% | 1.20 / 1.32 ms |
| `snell-v6` | **545.5 MB/s (473–567)** | 283.5 MB/s (186–526) | +92.4% | **736.5 MB/s (694–751)** | 735.4 MB/s (709–756) | +0.2% | 1.50 / 1.69 ms |

### 3. Client Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply; `total` = SOCKS5 request end-to-end latency.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) |
| :--- | ---: | ---: |
| `ss-aes256` | 0.50 / 0.57 ms | 1.26 / 1.44 ms |
| `ss-chacha20` | 0.53 / 0.57 ms | 1.26 / 1.39 ms |
| `ss-2022` | 0.56 / 0.69 ms | 1.39 / 1.51 ms |
| `vless-plain` | 0.54 / 5.83 ms | 1.40 / 6.63 ms |
| `vless-tls-vision` | 3.01 / 1.35 ms | 3.73 / 2.18 ms |
| `trojan-tls` | 2.96 / 1.40 ms | 3.65 / 2.25 ms |
| `hysteria2` | 0.30 / 0.36 ms | 1.20 / 1.32 ms |
| `snell-v6` | 0.54 / 0.58 ms | 1.50 / 1.69 ms |
