## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `15.55 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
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
| `ss-aes256` | **1010.4 MB/s (677–1453)** | 361.0 MB/s (292–566) | +179.9% | **1650.8 MB/s (1467–1795)** | 807.5 MB/s (740–811) | +104.4% | 1.11 / 12.32 ms |
| `ss-chacha20` | **592.2 MB/s (423–1001)** | 373.4 MB/s (327–420) | +58.6% | **1176.4 MB/s (1040–1362)** | 725.2 MB/s (694–753) | +62.2% | 1.15 / 13.58 ms |
| `ss-2022` | **1830.3 MB/s (1017–1912)** | 524.4 MB/s (425–638) | +249.0% | **2091.2 MB/s (1942–2296)** | 1467.8 MB/s (1295–1528) | +42.5% | 1.12 / 7.45 ms |
| `vless-plain` | **2585.7 MB/s (1754–2652)** | 1037.8 MB/s (379–2292) | +149.2% | **3137.7 MB/s (2397–3364)** | 2296.8 MB/s (2228–3051) | +36.6% | 1.16 / 1.34 ms |
| `vless-tls-vision` | **965.6 MB/s (731–1133)** | 458.2 MB/s (368–563) | +110.7% | **1497.0 MB/s (1262–1671)** | 893.8 MB/s (782–905) | +67.5% | 4.95 / 2.19 ms |
| `trojan-tls` | **675.9 MB/s (663–1171)** | 407.8 MB/s (363–548) | +65.7% | **1592.0 MB/s (1228–2005)** | 881.2 MB/s (755–930) | +80.7% | 4.78 / 2.09 ms |
| `hysteria2` | **222.0 MB/s (203–247)** | 65.1 MB/s (47–68) | +241.2% | **245.4 MB/s (236–252)** | 132.7 MB/s (129–149) | +84.9% | 1.35 / 1.51 ms |
| `snell-v6` | **590.7 MB/s (494–605)** | 360.4 MB/s (325–448) | +63.9% | **811.2 MB/s (726–854)** | 700.3 MB/s (680–734) | +15.8% | 1.32 / 1.76 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.48 / 11.41 ms | 1.11 / 12.32 ms | - |
| `ss-chacha20` | 0.49 / 12.77 ms | 1.15 / 13.58 ms | - |
| `ss-2022` | 0.47 / 6.52 ms | 1.12 / 7.45 ms | - |
| `vless-plain` | 0.45 / 0.57 ms | 1.16 / 1.34 ms | - |
| `vless-tls-vision` | 4.06 / 1.35 ms | 4.95 / 2.19 ms | 15.56 / 1.19 ms |
| `trojan-tls` | 4.08 / 1.33 ms | 4.78 / 2.09 ms | 15.60 / 1.21 ms |
| `hysteria2` | 0.34 / 0.41 ms | 1.35 / 1.51 ms | - |
| `snell-v6` | 0.50 / 0.59 ms | 1.32 / 1.76 ms | - |
