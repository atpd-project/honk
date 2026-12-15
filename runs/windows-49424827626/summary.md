## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.65 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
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
| `ss-aes256` | **1094.6 MB/s (965–2040)** | 451.4 MB/s (361–604) | +142.5% | **2473.7 MB/s (1687–2645)** | 1103.0 MB/s (1012–1113) | +124.3% | 11.97 / 1.30 ms |
| `ss-chacha20` | **579.3 MB/s (354–1013)** | 468.3 MB/s (412–565) | +23.7% | **1260.9 MB/s (1080–1473)** | 1024.0 MB/s (969–1050) | +23.1% | 15.48 / 1.20 ms |
| `ss-2022` | **956.5 MB/s (781–2530)** | 554.3 MB/s (512–698) | +72.6% | **2703.5 MB/s (1839–2840)** | 2008.8 MB/s (1690–2112) | +34.6% | 1.18 / 15.07 ms |
| `vless-plain` | **1332.1 MB/s (1026–3369)** | 784.7 MB/s (524–2165) | +69.8% | **3857.5 MB/s (3405–3988)** | 4092.1 MB/s (2946–4214) | -5.7% | 1.12 / 1.06 ms |
| `vless-tls-vision` | **1540.7 MB/s (1105–1872)** | 490.4 MB/s (443–607) | +214.2% | **2084.0 MB/s (1721–2270)** | 1175.7 MB/s (1002–1190) | +77.2% | 15.68 / 1.71 ms |
| `trojan-tls` | **875.4 MB/s (770–1197)** | 530.5 MB/s (428–769) | +65.0% | **2247.9 MB/s (1943–2590)** | 1191.9 MB/s (1079–1277) | +88.6% | 16.13 / 1.70 ms |
| `hysteria2` | **301.7 MB/s (268–355)** | 52.4 MB/s (34–85) | +475.7% | **357.2 MB/s (336–363)** | 132.5 MB/s (102–139) | +169.6% | 0.92 / 1.17 ms |
| `snell-v6` | **837.9 MB/s (649–861)** | 397.7 MB/s (238–617) | +110.7% | **1261.1 MB/s (1085–1284)** | 843.9 MB/s (745–962) | +49.4% | 13.78 / 1.72 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.43 / 0.54 ms | 11.97 / 1.30 ms | - |
| `ss-chacha20` | 14.64 / 0.49 ms | 15.48 / 1.20 ms | - |
| `ss-2022` | 0.61 / 14.39 ms | 1.18 / 15.07 ms | - |
| `vless-plain` | 0.48 / 0.44 ms | 1.12 / 1.06 ms | - |
| `vless-tls-vision` | 14.52 / 1.03 ms | 15.68 / 1.71 ms | 12.76 / 0.92 ms |
| `trojan-tls` | 14.86 / 1.03 ms | 16.13 / 1.70 ms | 15.02 / 1.03 ms |
| `hysteria2` | 0.23 / 0.32 ms | 0.92 / 1.17 ms | - |
| `snell-v6` | 12.87 / 0.63 ms | 13.78 / 1.72 ms | - |
