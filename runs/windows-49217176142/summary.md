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
| `ss-aes256` | **854.9 MB/s (286–1370)** | 436.5 MB/s (306–532) | +95.8% | **1696.6 MB/s (1254–1907)** | 795.8 MB/s (762–816) | +113.2% | 1.08 / 1.69 ms |
| `ss-chacha20` | **596.5 MB/s (296–964)** | 408.6 MB/s (369–506) | +46.0% | **1145.4 MB/s (1101–1267)** | 714.9 MB/s (698–736) | +60.2% | 1.18 / 1.71 ms |
| `ss-2022` | **857.6 MB/s (356–1906)** | 577.5 MB/s (436–646) | +48.5% | **2079.9 MB/s (1299–2353)** | 1336.4 MB/s (1144–1490) | +55.6% | 1.13 / 1.47 ms |
| `vless-plain` | **2533.1 MB/s (845–2583)** | 1576.2 MB/s (748–2825) | +60.7% | **2828.3 MB/s (2624–3236)** | 3055.2 MB/s (2446–3133) | -7.4% | 1.14 / 1.41 ms |
| `vless-tls-vision` | **469.8 MB/s (434–616)** | 373.4 MB/s (299–425) | +25.8% | **702.9 MB/s (614–794)** | 870.5 MB/s (850–905) | -19.3% | 4.86 / 2.22 ms |
| `trojan-tls` | **982.7 MB/s (566–1066)** | 563.4 MB/s (534–570) | +74.4% | **1234.4 MB/s (1200–1470)** | 898.3 MB/s (848–925) | +37.4% | 5.08 / 2.23 ms |
| `hysteria2` | **226.9 MB/s (178–233)** | 72.1 MB/s (69–83) | +214.9% | **213.0 MB/s (212–219)** | 130.4 MB/s (128–132) | +63.4% | 1.21 / 1.36 ms |
| `snell-v6` | **543.2 MB/s (473–649)** | 467.4 MB/s (403–480) | +16.2% | **832.4 MB/s (805–914)** | 632.1 MB/s (592–681) | +31.7% | 1.45 / 1.98 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.46 / 0.70 ms | 1.08 / 1.69 ms | - |
| `ss-chacha20` | 0.53 / 0.69 ms | 1.18 / 1.71 ms | - |
| `ss-2022` | 0.47 / 0.65 ms | 1.13 / 1.47 ms | - |
| `vless-plain` | 0.46 / 0.63 ms | 1.14 / 1.41 ms | - |
| `vless-tls-vision` | 4.01 / 1.36 ms | 4.86 / 2.22 ms | 15.76 / 1.19 ms |
| `trojan-tls` | 4.06 / 1.39 ms | 5.08 / 2.23 ms | 2.70 / 1.19 ms |
| `hysteria2` | 0.29 / 0.37 ms | 1.21 / 1.36 ms | - |
| `snell-v6` | 0.55 / 0.66 ms | 1.45 / 1.98 ms | - |
