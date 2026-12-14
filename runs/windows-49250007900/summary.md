## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.56 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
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
| `ss-aes256` | **1316.3 MB/s (480–1363)** | 529.0 MB/s (455–549) | +148.9% | **1659.8 MB/s (1270–1810)** | 814.4 MB/s (744–822) | +103.8% | 1.22 / 2.30 ms |
| `ss-chacha20` | **772.8 MB/s (529–1020)** | 461.3 MB/s (299–490) | +67.5% | **1166.1 MB/s (1116–1236)** | 702.7 MB/s (669–719) | +65.9% | 14.40 / 1.65 ms |
| `ss-2022` | **944.9 MB/s (725–1785)** | 607.8 MB/s (459–756) | +55.5% | **1885.2 MB/s (1809–2229)** | 1397.4 MB/s (1186–1477) | +34.9% | 1.22 / 1.57 ms |
| `vless-plain` | **1998.4 MB/s (849–2458)** | 1416.4 MB/s (693–1695) | +41.1% | **2858.7 MB/s (2633–3474)** | 2909.7 MB/s (1692–2972) | -1.8% | 1.20 / 1.48 ms |
| `vless-tls-vision` | **642.3 MB/s (434–1030)** | 395.8 MB/s (366–540) | +62.3% | **1175.0 MB/s (1048–1355)** | 887.2 MB/s (814–910) | +32.4% | 15.73 / 2.20 ms |
| `trojan-tls` | **675.9 MB/s (589–1003)** | 538.3 MB/s (341–570) | +25.6% | **1239.2 MB/s (1154–1359)** | 896.5 MB/s (850–920) | +38.2% | 5.30 / 2.15 ms |
| `hysteria2` | **198.7 MB/s (178–221)** | 65.8 MB/s (59–77) | +202.0% | **210.8 MB/s (205–214)** | 132.3 MB/s (129–148) | +59.3% | 1.57 / 1.86 ms |
| `snell-v6` | **618.1 MB/s (430–631)** | 372.6 MB/s (304–433) | +65.9% | **748.5 MB/s (686–891)** | 693.0 MB/s (639–714) | +8.0% | 1.41 / 1.93 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.53 / 0.80 ms | 1.22 / 2.30 ms | - |
| `ss-chacha20` | 13.43 / 0.66 ms | 14.40 / 1.65 ms | - |
| `ss-2022` | 0.51 / 0.72 ms | 1.22 / 1.57 ms | - |
| `vless-plain` | 0.48 / 0.63 ms | 1.20 / 1.48 ms | - |
| `vless-tls-vision` | 4.45 / 1.37 ms | 15.73 / 2.20 ms | 2.40 / 1.20 ms |
| `trojan-tls` | 4.35 / 1.34 ms | 5.30 / 2.15 ms | 15.71 / 1.26 ms |
| `hysteria2` | 0.42 / 0.52 ms | 1.57 / 1.86 ms | - |
| `snell-v6` | 0.52 / 0.64 ms | 1.41 / 1.93 ms | - |
