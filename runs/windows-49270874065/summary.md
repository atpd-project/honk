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
| `ss-aes256` | **921.5 MB/s (434–1861)** | 484.5 MB/s (300–693) | +90.2% | **2215.1 MB/s (1868–2458)** | 1072.1 MB/s (962–1129) | +106.6% | 1.02 / 1.18 ms |
| `ss-chacha20` | **476.8 MB/s (358–733)** | 427.4 MB/s (404–638) | +11.6% | **1542.9 MB/s (1323–1790)** | 1040.4 MB/s (965–1076) | +48.3% | 0.99 / 1.13 ms |
| `ss-2022` | **685.1 MB/s (412–2551)** | 600.8 MB/s (364–698) | +14.0% | **2800.5 MB/s (1839–3101)** | 1665.8 MB/s (1163–1849) | +68.1% | 15.42 / 13.00 ms |
| `vless-plain` | **1570.0 MB/s (1225–3644)** | 1383.5 MB/s (575–3810) | +13.5% | **3759.3 MB/s (1579–4203)** | 3622.6 MB/s (1234–3691) | +3.8% | 6.52 / 1.70 ms |
| `vless-tls-vision` | **967.4 MB/s (852–1671)** | 578.0 MB/s (469–684) | +67.4% | **1749.5 MB/s (1365–1927)** | 1140.2 MB/s (1037–1272) | +53.4% | 3.62 / 13.45 ms |
| `trojan-tls` | **696.9 MB/s (665–1500)** | 632.8 MB/s (465–814) | +10.1% | **1885.8 MB/s (1578–1984)** | 1026.8 MB/s (974–1072) | +83.7% | 3.56 / 1.77 ms |
| `hysteria2` | **288.4 MB/s (263–316)** | 37.1 MB/s (29–46) | +676.9% | **328.8 MB/s (317–331)** | 142.4 MB/s (131–148) | +130.9% | 1.13 / 6.77 ms |
| `snell-v6` | **661.9 MB/s (495–869)** | 538.2 MB/s (398–626) | +23.0% | **1054.7 MB/s (1017–1193)** | 981.4 MB/s (917–1011) | +7.5% | 7.44 / 14.02 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.46 / 0.47 ms | 1.02 / 1.18 ms | - |
| `ss-chacha20` | 0.42 / 0.46 ms | 0.99 / 1.13 ms | - |
| `ss-2022` | 14.53 / 12.20 ms | 15.42 / 13.00 ms | - |
| `vless-plain` | 5.97 / 0.75 ms | 6.52 / 1.70 ms | - |
| `vless-tls-vision` | 2.85 / 12.62 ms | 3.62 / 13.45 ms | 15.49 / 1.14 ms |
| `trojan-tls` | 2.87 / 1.10 ms | 3.56 / 1.77 ms | 15.67 / 1.04 ms |
| `hysteria2` | 0.30 / 5.59 ms | 1.13 / 6.77 ms | - |
| `snell-v6` | 6.43 / 12.68 ms | 7.44 / 14.02 ms | - |
