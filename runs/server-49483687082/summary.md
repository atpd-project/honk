## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `INTEL(R) XEON(R) PLATINUM 8573C` (4 vCPU, 15.6 GiB RAM, Linux/x86_64) | **Tier**: `fast`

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
| `ss-aes256` | **1980.9 MB/s (1873–2252)** | 858.7 MB/s (735–930) | +130.7% | **2733.9 MB/s (2313–2814)** | 1444.5 MB/s (1397–1542) | +89.3% | 2.90 / 5.08 ms |
| `ss-chacha20` | **1039.8 MB/s (884–1081)** | 644.0 MB/s (602–696) | +61.5% | **1139.7 MB/s (1064–1381)** | 1008.9 MB/s (972–1075) | +13.0% | 3.07 / 4.63 ms |
| `ss-2022` | **1751.9 MB/s (1617–2070)** | 1427.1 MB/s (1215–1716) | +22.8% | **2171.4 MB/s (2067–2270)** | 1976.2 MB/s (1854–2026) | +9.9% | 3.45 / 4.80 ms |
| `ss-2022-multi` | **2100.2 MB/s (1986–2145)** | 1428.4 MB/s (1419–1613) | +47.0% | **2509.7 MB/s (2267–2999)** | 1976.4 MB/s (1913–2033) | +27.0% | 3.55 / 3.95 ms |
| `vless-plain` | **3643.7 MB/s (2440–3858)** | 2542.2 MB/s (2375–2745) | +43.3% | **4326.0 MB/s (3963–5443)** | 3590.3 MB/s (3093–4031) | +20.5% | 3.55 / 3.94 ms |
| `vless-tls-vision` | **1753.0 MB/s (1714–1959)** | 870.1 MB/s (821–882) | +101.5% | **2378.6 MB/s (2288–2494)** | 1359.2 MB/s (1192–1415) | +75.0% | 5.42 / 16.37 ms |
| `vless-reality-vision` | **1505.5 MB/s (1344–1588)** | 893.4 MB/s (658–959) | +68.5% | **2245.3 MB/s (2123–2411)** | 1304.4 MB/s (1243–1352) | +72.1% | 9.01 / 28.84 ms |
| `trojan-tls` | **1682.8 MB/s (1595–1746)** | 902.2 MB/s (858–925) | +86.5% | **2616.5 MB/s (2312–2677)** | 1457.8 MB/s (1424–1500) | +79.5% | 7.39 / 16.29 ms |
| `hysteria2` | **569.6 MB/s (475–609)** | 414.4 MB/s (384–435) | +37.4% | **606.8 MB/s (582–631)** | 396.9 MB/s (390–406) | +52.9% | 3.19 / 3.27 ms |
| `snell-v6` | **981.9 MB/s (855–1032)** | 674.7 MB/s (623–864) | +45.5% | **1889.7 MB/s (1839–1943)** | 1271.4 MB/s (1227–1302) | +48.6% | 3.44 / 5.06 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1980.9 MB/s (1873–2252) | 1301.4 MB/s (1213–1448) | +52.2% | 2733.9 MB/s (2313–2814) | 2040.7 MB/s (2013–2084) | +34.0% |
| `ss-chacha20` | 1039.8 MB/s (884–1081) | 843.7 MB/s (665–847) | +23.2% | 1139.7 MB/s (1064–1381) | 1241.3 MB/s (1169–1306) | -8.2% |
| `ss-2022` | 1751.9 MB/s (1617–2070) | 1584.5 MB/s (1255–1645) | +10.6% | 2171.4 MB/s (2067–2270) | 2345.6 MB/s (2088–2450) | -7.4% |
| `ss-2022-multi` | 2100.2 MB/s (1986–2145) | - | - | 2509.7 MB/s (2267–2999) | - | - |
| `vless-plain` | 3643.7 MB/s (2440–3858) | 2903.3 MB/s (2808–3054) | +25.5% | 4326.0 MB/s (3963–5443) | 4905.2 MB/s (4381–5225) | -11.8% |
| `vless-tls-vision` | 1753.0 MB/s (1714–1959) | 1382.9 MB/s (1125–1440) | +26.8% | 2378.6 MB/s (2288–2494) | 2078.3 MB/s (1978–2263) | +14.5% |
| `vless-reality-vision` | 1505.5 MB/s (1344–1588) | - | - | 2245.3 MB/s (2123–2411) | - | - |
| `trojan-tls` | 1682.8 MB/s (1595–1746) | 1565.9 MB/s (1413–1795) | +7.5% | 2616.5 MB/s (2312–2677) | 2290.8 MB/s (2128–2503) | +14.2% |
| `hysteria2` | 569.6 MB/s (475–609) | 437.3 MB/s (392–450) | +30.3% | 606.8 MB/s (582–631) | 521.0 MB/s (508–536) | +16.5% |
| `snell-v6` | 981.9 MB/s (855–1032) | 901.1 MB/s (673–958) | +9.0% | 1889.7 MB/s (1839–1943) | 1414.2 MB/s (1393–1460) | +33.6% |
