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
| `ss-aes256` | **981.8 MB/s (510–1876)** | 649.5 MB/s (411–692) | +51.2% | **2096.7 MB/s (1260–2303)** | 990.4 MB/s (897–1210) | +111.7% | 13.13 / 1.19 ms |
| `ss-chacha20` | **644.2 MB/s (455–1220)** | 461.8 MB/s (389–591) | +39.5% | **1460.3 MB/s (1146–1536)** | 783.2 MB/s (732–837) | +86.5% | 15.42 / 1.16 ms |
| `ss-2022` | **996.9 MB/s (587–1048)** | 645.5 MB/s (238–713) | +54.4% | **2630.3 MB/s (2447–2776)** | 1647.9 MB/s (1510–1651) | +59.6% | 15.67 / 1.19 ms |
| `vless-plain` | **655.2 MB/s (496–3155)** | 1019.6 MB/s (537–2303) | -35.7% | **3636.3 MB/s (1637–4101)** | 2068.6 MB/s (1515–3209) | +75.8% | 15.57 / 1.27 ms |
| `vless-tls-vision` | **740.0 MB/s (663–947)** | 517.9 MB/s (422–634) | +42.9% | **1600.2 MB/s (1424–1658)** | 911.4 MB/s (836–1057) | +75.6% | 15.40 / 1.76 ms |
| `trojan-tls` | **680.6 MB/s (606–1370)** | 504.0 MB/s (446–637) | +35.0% | **1604.9 MB/s (1501–2054)** | 1217.7 MB/s (1154–1274) | +31.8% | 15.39 / 1.70 ms |
| `hysteria2` | **292.2 MB/s (261–327)** | 49.7 MB/s (42–98) | +488.4% | **243.3 MB/s (242–322)** | 161.7 MB/s (142–201) | +50.5% | 1.12 / 1.48 ms |
| `snell-v6` | **689.5 MB/s (529–839)** | 431.6 MB/s (300–579) | +59.8% | **1015.7 MB/s (922–1209)** | 966.5 MB/s (825–998) | +5.1% | 1.12 / 1.68 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 12.37 / 0.50 ms | 13.13 / 1.19 ms | - |
| `ss-chacha20` | 14.41 / 0.48 ms | 15.42 / 1.16 ms | - |
| `ss-2022` | 14.67 / 0.53 ms | 15.67 / 1.19 ms | - |
| `vless-plain` | 13.95 / 0.56 ms | 15.57 / 1.27 ms | - |
| `vless-tls-vision` | 14.19 / 1.06 ms | 15.40 / 1.76 ms | 14.30 / 15.40 ms |
| `trojan-tls` | 14.08 / 1.05 ms | 15.39 / 1.70 ms | 15.39 / 1.06 ms |
| `hysteria2` | 0.30 / 0.40 ms | 1.12 / 1.48 ms | - |
| `snell-v6` | 0.43 / 0.54 ms | 1.12 / 1.68 ms | - |
