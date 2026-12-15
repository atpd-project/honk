## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.66 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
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
| `ss-aes256` | **1066.4 MB/s (695–1213)** | 298.2 MB/s (253–387) | +257.6% | **1336.5 MB/s (1212–1511)** | 685.4 MB/s (578–884) | +95.0% | 1.51 / 14.74 ms |
| `ss-chacha20` | **769.3 MB/s (516–843)** | 285.3 MB/s (215–357) | +169.6% | **1048.7 MB/s (862–1141)** | 622.3 MB/s (521–644) | +68.5% | 1.55 / 1.88 ms |
| `ss-2022` | **685.5 MB/s (516–935)** | 516.0 MB/s (337–740) | +32.8% | **1638.3 MB/s (1076–1760)** | 1259.5 MB/s (1186–1421) | +30.1% | 12.34 / 15.56 ms |
| `vless-plain` | **1161.5 MB/s (428–1560)** | 645.8 MB/s (327–766) | +79.9% | **2356.6 MB/s (2212–2698)** | 1738.9 MB/s (1554–2192) | +35.5% | 1.72 / 2.09 ms |
| `vless-tls-vision` | **837.7 MB/s (646–955)** | 508.7 MB/s (463–634) | +64.7% | **1389.7 MB/s (1348–1414)** | 868.5 MB/s (780–956) | +60.0% | 11.19 / 14.66 ms |
| `trojan-tls` | **1126.8 MB/s (639–1214)** | 510.2 MB/s (416–539) | +120.9% | **1501.6 MB/s (1220–1666)** | 898.4 MB/s (815–994) | +67.1% | 15.56 / 15.48 ms |
| `hysteria2` | **246.1 MB/s (209–261)** | 113.3 MB/s (81–118) | +117.2% | **266.4 MB/s (259–270)** | 160.2 MB/s (159–161) | +66.2% | 14.12 / 12.32 ms |
| `snell-v6` | **659.8 MB/s (538–681)** | 383.5 MB/s (305–491) | +72.1% | **835.4 MB/s (723–880)** | 701.9 MB/s (675–762) | +19.0% | 1.82 / 7.84 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.66 / 13.35 ms | 1.51 / 14.74 ms | - |
| `ss-chacha20` | 0.64 / 0.77 ms | 1.55 / 1.88 ms | - |
| `ss-2022` | 11.42 / 14.42 ms | 12.34 / 15.56 ms | - |
| `vless-plain` | 0.64 / 0.95 ms | 1.72 / 2.09 ms | - |
| `vless-tls-vision` | 4.67 / 13.55 ms | 11.19 / 14.66 ms | 14.82 / 1.61 ms |
| `trojan-tls` | 14.36 / 14.35 ms | 15.56 / 15.48 ms | 13.51 / 1.55 ms |
| `hysteria2` | 12.87 / 10.93 ms | 14.12 / 12.32 ms | - |
| `snell-v6` | 0.68 / 6.35 ms | 1.82 / 7.84 ms | - |
