## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `AMD EPYC 9V45 96-Core Processor` (4 vCPU, 15.6 GiB RAM, Linux/x86_64) | **Tier**: `fast`

### 1. Functional Interop & Fallback Matrix

| Test Case | Status | Details |
| :--- | :---: | :--- |
| `mixed-http` | **PASS** | 64 KiB SHA-256 verified |
| `mixed-socks5` | **PASS** | 64 KiB SHA-256 verified |
| `ss-aes256` | **PASS** | 64 KiB SHA-256 verified |
| `ss-chacha20` | **PASS** | 64 KiB SHA-256 verified |
| `ss-2022` | **PASS** | 64 KiB SHA-256 verified |
| `ss-2022-multi` | **PASS** | 64 KiB SHA-256 verified |
| `vless-plain` | **PASS** | 64 KiB SHA-256 verified |
| `vless-tls-vision` | **PASS** | 64 KiB SHA-256 verified |
| `vless-reality-vision` | **PASS** | 64 KiB SHA-256 verified |
| `trojan-tls` | **PASS** | 64 KiB SHA-256 verified |
| `hysteria2` | **PASS** | 64 KiB SHA-256 verified |
| `snell-v6` | **PASS** | 64 KiB SHA-256 verified |
| `mixed-udp` | **PASS** | SOCKS5 UDP echo verified |
| `ss-aes256-udp` | **PASS** | SOCKS5 UDP echo verified |
| `ss-2022-udp` | **PASS** | SOCKS5 UDP echo verified |
| `vless-plain-udp` | **PASS** | SOCKS5 UDP echo verified |
| `trojan-tls-udp` | **PASS** | SOCKS5 UDP echo verified |
| `hysteria2-udp` | **PASS** | SOCKS5 UDP echo verified |
| `routing-block` | **PASS** | domain(suffix: blocked.invalid) rejected |
| `vless-reality-fallback` | **PASS** | unauthorized TLS spliced to fallback_dest |
| `shadowtls-v3-fallback` | **PASS** | unauthorized TLS spliced to handshake_dest |

### 2. End-to-End Speed Comparison (`honk↔honk` vs `sing-box↔sing-box`)

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **2362.5 MB/s (2289–2583)** | 693.4 MB/s (683–741) | +240.7% | **2914.4 MB/s (2860–3117)** | 1362.3 MB/s (1299–1392) | +113.9% | 3.02 / 3.51 ms |
| `ss-chacha20` | **1281.6 MB/s (1172–1380)** | 657.1 MB/s (644–689) | +95.1% | **1808.0 MB/s (1733–1943)** | 1195.6 MB/s (1096–1239) | +51.2% | 3.18 / 2.63 ms |
| `ss-2022` | **2605.1 MB/s (2369–2682)** | 1492.3 MB/s (1341–1572) | +74.6% | **3154.6 MB/s (2783–3231)** | 2067.5 MB/s (1996–2174) | +52.6% | 3.27 / 3.54 ms |
| `ss-2022-multi` | **2374.2 MB/s (2261–2657)** | 1499.8 MB/s (1378–1575) | +58.3% | **3066.1 MB/s (2812–3209)** | 1913.6 MB/s (1901–2170) | +60.2% | 3.06 / 3.81 ms |
| `vless-plain` | **4580.0 MB/s (4031–4765)** | 3212.4 MB/s (2848–3284) | +42.6% | **5206.2 MB/s (4753–5530)** | 3953.6 MB/s (3668–4332) | +31.7% | 2.55 / 2.79 ms |
| `vless-tls-vision` | **1311.8 MB/s (1284–1377)** | 902.3 MB/s (861–973) | +45.4% | **2690.2 MB/s (2295–2743)** | 1332.2 MB/s (1192–1475) | +101.9% | 7.44 / 12.08 ms |
| `vless-reality-vision` | **1347.2 MB/s (1252–1442)** | 833.0 MB/s (794–890) | +61.7% | **2620.5 MB/s (2475–2748)** | 1383.5 MB/s (1174–1416) | +89.4% | 9.00 / 23.33 ms |
| `trojan-tls` | **1355.8 MB/s (1339–1583)** | 926.4 MB/s (913–965) | +46.4% | **2656.1 MB/s (2520–2829)** | 1479.3 MB/s (1402–1585) | +79.5% | 6.62 / 7.53 ms |
| `hysteria2` | **584.9 MB/s (571–621)** | 519.1 MB/s (437–524) | +12.7% | **575.0 MB/s (540–587)** | 488.0 MB/s (477–507) | +17.8% | 4.10 / 3.59 ms |
| `snell-v6` | **904.5 MB/s (826–951)** | 579.3 MB/s (563–588) | +56.1% | **1744.4 MB/s (1671–1888)** | 1086.3 MB/s (959–1197) | +60.6% | 4.62 / 4.68 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2362.5 MB/s (2289–2583) | 1333.3 MB/s (1111–1360) | +77.2% | 2914.4 MB/s (2860–3117) | 2184.7 MB/s (2128–2326) | +33.4% |
| `ss-chacha20` | 1281.6 MB/s (1172–1380) | 875.6 MB/s (786–929) | +46.4% | 1808.0 MB/s (1733–1943) | 1694.0 MB/s (1630–1781) | +6.7% |
| `ss-2022` | 2605.1 MB/s (2369–2682) | 1590.9 MB/s (1487–2027) | +63.7% | 3154.6 MB/s (2783–3231) | 2451.0 MB/s (2371–2566) | +28.7% |
| `ss-2022-multi` | 2374.2 MB/s (2261–2657) | - | - | 3066.1 MB/s (2812–3209) | - | - |
| `vless-plain` | 4580.0 MB/s (4031–4765) | 2893.2 MB/s (2581–3010) | +58.3% | 5206.2 MB/s (4753–5530) | 4476.6 MB/s (4192–4662) | +16.3% |
| `vless-tls-vision` | 1311.8 MB/s (1284–1377) | 1748.4 MB/s (1656–1913) | -25.0% | 2690.2 MB/s (2295–2743) | 2594.0 MB/s (2282–2662) | +3.7% |
| `vless-reality-vision` | 1347.2 MB/s (1252–1442) | - | - | 2620.5 MB/s (2475–2748) | - | - |
| `trojan-tls` | 1355.8 MB/s (1339–1583) | 1629.0 MB/s (1541–1844) | -16.8% | 2656.1 MB/s (2520–2829) | 1925.0 MB/s (1679–2374) | +38.0% |
| `hysteria2` | 584.9 MB/s (571–621) | 569.5 MB/s (538–576) | +2.7% | 575.0 MB/s (540–587) | 624.5 MB/s (593–629) | -7.9% |
| `snell-v6` | 904.5 MB/s (826–951) | 775.8 MB/s (770–871) | +16.6% | 1744.4 MB/s (1671–1888) | 1402.3 MB/s (1356–1461) | +24.4% |
