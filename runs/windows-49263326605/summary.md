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
| `ss-aes256` | **872.8 MB/s (695–1092)** | 579.9 MB/s (474–818) | +50.5% | **2166.4 MB/s (2049–2517)** | 1071.1 MB/s (1043–1119) | +102.3% | 0.89 / 12.72 ms |
| `ss-chacha20` | **572.2 MB/s (509–743)** | 499.3 MB/s (293–660) | +14.6% | **1562.7 MB/s (1411–1589)** | 1005.1 MB/s (959–1010) | +55.5% | 1.32 / 6.92 ms |
| `ss-2022` | **1202.1 MB/s (512–2571)** | 549.9 MB/s (434–959) | +118.6% | **2484.0 MB/s (2054–3176)** | 1928.4 MB/s (1264–2129) | +28.8% | 6.48 / 11.90 ms |
| `vless-plain` | **705.5 MB/s (526–1349)** | 1047.9 MB/s (662–2321) | -32.7% | **2972.8 MB/s (1723–3596)** | 3757.2 MB/s (2775–3866) | -20.9% | 0.93 / 1.07 ms |
| `vless-tls-vision` | **886.3 MB/s (607–1380)** | 721.7 MB/s (534–759) | +22.8% | **1687.8 MB/s (1495–1913)** | 1203.9 MB/s (1010–1232) | +40.2% | 3.52 / 1.82 ms |
| `trojan-tls` | **943.9 MB/s (685–984)** | 581.8 MB/s (489–763) | +62.2% | **1638.3 MB/s (1509–1957)** | 1145.2 MB/s (1022–1304) | +43.1% | 15.76 / 1.75 ms |
| `hysteria2` | **313.8 MB/s (270–337)** | 31.2 MB/s (27–35) | +904.5% | **320.2 MB/s (313–332)** | 131.6 MB/s (128–139) | +143.3% | 1.04 / 1.12 ms |
| `snell-v6` | **657.6 MB/s (520–668)** | 524.3 MB/s (322–644) | +25.4% | **1161.7 MB/s (976–1340)** | 956.6 MB/s (865–1006) | +21.4% | 1.08 / 1.46 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.39 / 11.86 ms | 0.89 / 12.72 ms | - |
| `ss-chacha20` | 0.59 / 6.00 ms | 1.32 / 6.92 ms | - |
| `ss-2022` | 5.75 / 11.19 ms | 6.48 / 11.90 ms | - |
| `vless-plain` | 0.37 / 0.45 ms | 0.93 / 1.07 ms | - |
| `vless-tls-vision` | 2.79 / 1.09 ms | 3.52 / 1.82 ms | 14.79 / 1.00 ms |
| `trojan-tls` | 14.95 / 1.08 ms | 15.76 / 1.75 ms | 1.55 / 1.03 ms |
| `hysteria2` | 0.28 / 0.30 ms | 1.04 / 1.12 ms | - |
| `snell-v6` | 0.40 / 0.48 ms | 1.08 / 1.46 ms | - |
