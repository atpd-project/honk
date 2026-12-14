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
| `ss-aes256` | **892.1 MB/s (416–1974)** | 487.7 MB/s (337–603) | +82.9% | **2457.5 MB/s (1839–2542)** | 1158.1 MB/s (1131–1207) | +112.2% | 1.18 / 6.97 ms |
| `ss-chacha20` | **1037.2 MB/s (814–1257)** | 444.9 MB/s (372–467) | +133.1% | **1669.6 MB/s (1204–1770)** | 990.9 MB/s (934–1013) | +68.5% | 1.30 / 1.15 ms |
| `ss-2022` | **1171.3 MB/s (656–2729)** | 642.3 MB/s (371–751) | +82.4% | **2835.9 MB/s (1635–3047)** | 1829.8 MB/s (1263–2082) | +55.0% | 1.18 / 14.32 ms |
| `vless-plain` | **3113.8 MB/s (944–3554)** | 1581.0 MB/s (682–3661) | +96.9% | **4122.6 MB/s (2084–4533)** | 3633.4 MB/s (2611–3807) | +13.5% | 0.97 / 1.10 ms |
| `vless-tls-vision` | **912.4 MB/s (674–1564)** | 515.0 MB/s (469–749) | +77.2% | **1766.3 MB/s (1609–1792)** | 1207.0 MB/s (1145–1274) | +46.3% | 4.06 / 1.79 ms |
| `trojan-tls` | **724.4 MB/s (680–1612)** | 644.9 MB/s (409–903) | +12.3% | **1747.0 MB/s (1584–1886)** | 1233.5 MB/s (973–1273) | +41.6% | 15.39 / 1.69 ms |
| `hysteria2` | **306.8 MB/s (260–347)** | 32.1 MB/s (31–34) | +856.8% | **323.5 MB/s (317–328)** | 169.0 MB/s (125–208) | +91.4% | 1.02 / 1.36 ms |
| `snell-v6` | **611.6 MB/s (512–837)** | 510.7 MB/s (358–667) | +19.8% | **1167.9 MB/s (1004–1470)** | 1046.6 MB/s (926–1069) | +11.6% | 1.09 / 1.33 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.44 / 6.22 ms | 1.18 / 6.97 ms | - |
| `ss-chacha20` | 0.58 / 0.48 ms | 1.30 / 1.15 ms | - |
| `ss-2022` | 0.46 / 13.62 ms | 1.18 / 14.32 ms | - |
| `vless-plain` | 0.40 / 0.47 ms | 0.97 / 1.10 ms | - |
| `vless-tls-vision` | 3.22 / 1.08 ms | 4.06 / 1.79 ms | 15.52 / 0.95 ms |
| `trojan-tls` | 14.61 / 1.05 ms | 15.39 / 1.69 ms | 15.55 / 0.90 ms |
| `hysteria2` | 0.27 / 0.39 ms | 1.02 / 1.36 ms | - |
| `snell-v6` | 0.40 / 0.43 ms | 1.09 / 1.33 ms | - |
