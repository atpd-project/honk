## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.56 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
- **Runner**: `AMD EPYC 7763 64-Core Processor` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `slow`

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
| `ss-aes256` | **621.2 MB/s (377–778)** | 317.7 MB/s (174–336) | +95.6% | **1139.9 MB/s (1099–1211)** | 479.7 MB/s (434–558) | +137.6% | 1.78 / 8.27 ms |
| `ss-chacha20` | **585.2 MB/s (451–634)** | 217.4 MB/s (208–251) | +169.2% | **918.9 MB/s (798–946)** | 423.7 MB/s (409–435) | +116.9% | 1.97 / 2.10 ms |
| `ss-2022` | **889.0 MB/s (510–1246)** | 439.4 MB/s (335–670) | +102.3% | **1502.7 MB/s (1291–1515)** | 949.9 MB/s (887–1134) | +58.2% | 1.65 / 1.98 ms |
| `vless-plain` | **911.2 MB/s (703–1983)** | 1179.9 MB/s (543–2076) | -22.8% | **2185.2 MB/s (1201–2528)** | 2323.2 MB/s (1853–2359) | -5.9% | 1.63 / 1.98 ms |
| `vless-tls-vision` | **553.0 MB/s (365–778)** | 375.7 MB/s (322–380) | +47.2% | **854.2 MB/s (770–965)** | 603.4 MB/s (567–638) | +41.6% | 7.23 / 3.02 ms |
| `trojan-tls` | **661.5 MB/s (448–771)** | 386.9 MB/s (327–425) | +71.0% | **887.9 MB/s (754–958)** | 638.2 MB/s (598–660) | +39.1% | 6.90 / 3.17 ms |
| `hysteria2` | **133.0 MB/s (128–139)** | 94.8 MB/s (90–97) | +40.2% | **125.4 MB/s (118–132)** | 87.1 MB/s (86–88) | +44.0% | 2.06 / 1.97 ms |
| `snell-v6` | **279.7 MB/s (224–296)** | 274.2 MB/s (249–321) | +2.0% | **396.9 MB/s (350–569)** | 467.8 MB/s (465–485) | -15.1% | 2.03 / 2.56 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.73 / 6.26 ms | 1.78 / 8.27 ms | - |
| `ss-chacha20` | 0.86 / 0.86 ms | 1.97 / 2.10 ms | - |
| `ss-2022` | 0.70 / 0.89 ms | 1.65 / 1.98 ms | - |
| `vless-plain` | 0.67 / 0.82 ms | 1.63 / 1.98 ms | - |
| `vless-tls-vision` | 5.76 / 1.83 ms | 7.23 / 3.02 ms | 15.82 / 1.66 ms |
| `trojan-tls` | 5.59 / 1.91 ms | 6.90 / 3.17 ms | 15.75 / 1.65 ms |
| `hysteria2` | 0.55 / 0.53 ms | 2.06 / 1.97 ms | - |
| `snell-v6` | 0.79 / 0.91 ms | 2.03 / 2.56 ms | - |
