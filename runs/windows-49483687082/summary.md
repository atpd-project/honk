## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `15.53 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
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
| `ss-aes256` | **651.0 MB/s (526–791)** | 377.2 MB/s (351–539) | +72.6% | **823.3 MB/s (759–837)** | 799.0 MB/s (742–825) | +3.0% | 1.26 / 1.66 ms |
| `ss-chacha20` | **587.2 MB/s (559–684)** | 365.2 MB/s (320–387) | +60.8% | **760.0 MB/s (707–764)** | 724.7 MB/s (685–754) | +4.9% | 1.28 / 1.41 ms |
| `ss-2022` | **1092.2 MB/s (771–1271)** | 505.9 MB/s (360–756) | +115.9% | **1501.1 MB/s (1469–1515)** | 1348.8 MB/s (1132–1486) | +11.3% | 1.31 / 1.48 ms |
| `vless-plain` | **1519.1 MB/s (943–2379)** | 2603.7 MB/s (981–2700) | -41.7% | **3022.2 MB/s (2579–3222)** | 2926.9 MB/s (2615–3060) | +3.3% | 1.25 / 1.51 ms |
| `vless-tls-vision` | **733.1 MB/s (452–829)** | 534.6 MB/s (370–553) | +37.1% | **912.0 MB/s (888–932)** | 818.9 MB/s (791–850) | +11.4% | 3.79 / 2.29 ms |
| `trojan-tls` | **691.3 MB/s (647–840)** | 447.5 MB/s (418–552) | +54.5% | **1020.8 MB/s (972–1043)** | 897.4 MB/s (843–929) | +13.7% | 3.66 / 2.12 ms |
| `hysteria2` | **118.2 MB/s (82–135)** | 71.6 MB/s (68–84) | +65.2% | **78.8 MB/s (77–82)** | 133.8 MB/s (128–134) | -41.1% | 1.24 / 1.38 ms |
| `snell-v6` | **500.5 MB/s (431–518)** | 349.0 MB/s (300–437) | +43.4% | **677.5 MB/s (634–690)** | 719.9 MB/s (702–742) | -5.9% | 1.72 / 1.70 ms |

### 3. Client Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply; `total` = SOCKS5 request end-to-end latency.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) |
| :--- | ---: | ---: |
| `ss-aes256` | 0.49 / 0.71 ms | 1.26 / 1.66 ms |
| `ss-chacha20` | 0.49 / 0.58 ms | 1.28 / 1.41 ms |
| `ss-2022` | 0.50 / 0.66 ms | 1.31 / 1.48 ms |
| `vless-plain` | 0.49 / 0.64 ms | 1.25 / 1.51 ms |
| `vless-tls-vision` | 3.00 / 1.43 ms | 3.79 / 2.29 ms |
| `trojan-tls` | 2.94 / 1.33 ms | 3.66 / 2.12 ms |
| `hysteria2` | 0.31 / 0.37 ms | 1.24 / 1.38 ms |
| `snell-v6` | 0.60 / 0.56 ms | 1.72 / 1.70 ms |
