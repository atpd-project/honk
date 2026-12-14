## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.54 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
- **Runner**: `INTEL(R) XEON(R) PLATINUM 8573C` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `fast`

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
| `ss-aes256` | **1076.2 MB/s (692–1094)** | 372.5 MB/s (292–533) | +188.9% | **1222.8 MB/s (1106–1299)** | 711.3 MB/s (660–737) | +71.9% | 14.11 / 13.69 ms |
| `ss-chacha20` | **548.2 MB/s (418–714)** | 280.6 MB/s (159–328) | +95.4% | **902.2 MB/s (864–955)** | 580.8 MB/s (562–610) | +55.4% | 1.74 / 2.20 ms |
| `ss-2022` | **828.7 MB/s (441–1322)** | 409.4 MB/s (310–525) | +102.4% | **1498.3 MB/s (1413–1588)** | 1289.4 MB/s (923–1343) | +16.2% | 7.80 / 6.94 ms |
| `vless-plain` | **1079.4 MB/s (397–2118)** | 787.7 MB/s (475–1268) | +37.0% | **2272.2 MB/s (1702–2368)** | 1816.8 MB/s (1712–2052) | +25.1% | 1.71 / 15.77 ms |
| `vless-tls-vision` | **503.3 MB/s (385–663)** | 413.4 MB/s (350–532) | +21.7% | **1006.2 MB/s (885–1085)** | 729.3 MB/s (721–827) | +38.0% | 6.05 / 14.72 ms |
| `trojan-tls` | **487.6 MB/s (354–1023)** | 421.1 MB/s (414–469) | +15.8% | **1062.4 MB/s (901–1167)** | 814.8 MB/s (754–834) | +30.4% | 5.95 / 14.09 ms |
| `hysteria2` | **193.0 MB/s (175–218)** | 100.2 MB/s (84–113) | +92.6% | **198.2 MB/s (190–201)** | 135.0 MB/s (134–138) | +46.8% | 2.21 / 13.16 ms |
| `snell-v6` | **552.9 MB/s (467–590)** | 337.0 MB/s (278–386) | +64.1% | **710.7 MB/s (571–803)** | 651.5 MB/s (581–672) | +9.1% | 1.96 / 12.67 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 13.23 / 12.49 ms | 14.11 / 13.69 ms | - |
| `ss-chacha20` | 0.73 / 0.87 ms | 1.74 / 2.20 ms | - |
| `ss-2022` | 6.83 / 5.79 ms | 7.80 / 6.94 ms | - |
| `vless-plain` | 0.67 / 14.59 ms | 1.71 / 15.77 ms | - |
| `vless-tls-vision` | 4.64 / 13.56 ms | 6.05 / 14.72 ms | 15.67 / 1.76 ms |
| `trojan-tls` | 4.80 / 12.88 ms | 5.95 / 14.09 ms | 15.71 / 6.79 ms |
| `hysteria2` | 0.61 / 11.60 ms | 2.21 / 13.16 ms | - |
| `snell-v6` | 0.69 / 11.13 ms | 1.96 / 12.67 ms | - |
