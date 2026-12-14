## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.56 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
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
| `ss-aes256` | **859.9 MB/s (571–1072)** | 531.4 MB/s (477–699) | +61.8% | **2299.7 MB/s (2170–2610)** | 1004.0 MB/s (936–1138) | +129.0% | 14.26 / 1.11 ms |
| `ss-chacha20` | **659.0 MB/s (541–1166)** | 461.5 MB/s (290–635) | +42.8% | **1500.8 MB/s (1409–1551)** | 1012.9 MB/s (972–1044) | +48.2% | 0.90 / 1.14 ms |
| `ss-2022` | **1011.7 MB/s (946–1436)** | 994.1 MB/s (407–1173) | +1.8% | **2681.2 MB/s (1935–3144)** | 1894.0 MB/s (1480–2101) | +41.6% | 0.93 / 6.70 ms |
| `vless-plain` | **1005.7 MB/s (729–2761)** | 2414.1 MB/s (891–4005) | -58.3% | **3453.2 MB/s (2778–3704)** | 3565.8 MB/s (2667–4020) | -3.2% | 13.62 / 1.16 ms |
| `vless-tls-vision` | **1297.3 MB/s (793–1542)** | 420.5 MB/s (413–767) | +208.5% | **1797.1 MB/s (1625–1859)** | 1155.5 MB/s (1125–1240) | +55.5% | 3.55 / 1.79 ms |
| `trojan-tls` | **930.8 MB/s (686–1608)** | 738.1 MB/s (463–782) | +26.1% | **1964.8 MB/s (1706–2091)** | 1179.0 MB/s (1114–1217) | +66.6% | 3.47 / 1.69 ms |
| `hysteria2` | **273.6 MB/s (206–313)** | 35.5 MB/s (31–49) | +670.1% | **329.4 MB/s (325–338)** | 133.5 MB/s (127–139) | +146.8% | 1.01 / 1.13 ms |
| `snell-v6` | **676.0 MB/s (554–886)** | 500.4 MB/s (348–671) | +35.1% | **1166.6 MB/s (1012–1222)** | 946.7 MB/s (928–969) | +23.2% | 1.09 / 1.48 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 13.00 / 0.44 ms | 14.26 / 1.11 ms | - |
| `ss-chacha20` | 0.39 / 0.48 ms | 0.90 / 1.14 ms | - |
| `ss-2022` | 0.40 / 6.04 ms | 0.93 / 6.70 ms | - |
| `vless-plain` | 13.00 / 0.48 ms | 13.62 / 1.16 ms | - |
| `vless-tls-vision` | 2.89 / 1.09 ms | 3.55 / 1.79 ms | 1.65 / 0.95 ms |
| `trojan-tls` | 2.86 / 1.05 ms | 3.47 / 1.69 ms | 1.65 / 0.96 ms |
| `hysteria2` | 0.26 / 0.30 ms | 1.01 / 1.13 ms | - |
| `snell-v6` | 0.40 / 0.49 ms | 1.09 / 1.48 ms | - |
