## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `AMD EPYC 9V74 80-Core Processor` (4 vCPU, 15.6 GiB RAM, Linux/x86_64) | **Tier**: `fast`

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
| `ss-aes256` | **1951.0 MB/s (1705–2067)** | 582.6 MB/s (571–628) | +234.9% | **2483.4 MB/s (2294–2623)** | 1049.9 MB/s (988–1085) | +136.5% | 3.92 / 3.58 ms |
| `ss-chacha20` | **1053.2 MB/s (947–1167)** | 537.6 MB/s (507–569) | +95.9% | **1424.9 MB/s (1366–1528)** | 919.2 MB/s (906–957) | +55.0% | 3.39 / 4.41 ms |
| `ss-2022` | **2112.7 MB/s (1964–2143)** | 1233.2 MB/s (1187–1291) | +71.3% | **2622.9 MB/s (2534–2785)** | 1667.6 MB/s (1636–1730) | +57.3% | 3.69 / 5.05 ms |
| `ss-2022-multi` | **1690.4 MB/s (1622–1869)** | 1315.0 MB/s (1178–1318) | +28.5% | **2637.4 MB/s (2522–2654)** | 1664.2 MB/s (1552–1825) | +58.5% | 3.27 / 5.48 ms |
| `vless-plain` | **3901.4 MB/s (3642–4022)** | 2741.5 MB/s (2605–2815) | +42.3% | **4111.1 MB/s (3818–4426)** | 3608.7 MB/s (3392–3667) | +13.9% | 2.92 / 3.51 ms |
| `vless-tls-vision` | **1763.2 MB/s (1693–1772)** | 689.4 MB/s (667–716) | +155.8% | **2418.1 MB/s (2350–2438)** | 1137.1 MB/s (1014–1189) | +112.7% | 5.74 / 15.04 ms |
| `vless-reality-vision` | **1217.8 MB/s (1094–1297)** | 727.8 MB/s (658–747) | +67.3% | **2166.2 MB/s (2021–2267)** | 1087.2 MB/s (1026–1128) | +99.3% | 6.78 / 32.63 ms |
| `trojan-tls` | **1609.4 MB/s (1521–1700)** | 750.6 MB/s (724–790) | +114.4% | **2350.7 MB/s (2300–2555)** | 1231.3 MB/s (1131–1255) | +90.9% | 6.05 / 10.24 ms |
| `hysteria2` | **543.6 MB/s (491–555)** | 389.9 MB/s (388–432) | +39.4% | **547.1 MB/s (526–565)** | 378.5 MB/s (366–387) | +44.5% | 3.71 / 4.37 ms |
| `snell-v6` | **1432.3 MB/s (1389–1490)** | 472.7 MB/s (466–477) | +203.0% | **2402.0 MB/s (2382–2497)** | 901.8 MB/s (862–974) | +166.4% | 3.23 / 3.55 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1951.0 MB/s (1705–2067) | 906.9 MB/s (831–940) | +115.1% | 2483.4 MB/s (2294–2623) | 1835.0 MB/s (1763–1994) | +35.3% |
| `ss-chacha20` | 1053.2 MB/s (947–1167) | 700.4 MB/s (646–810) | +50.4% | 1424.9 MB/s (1366–1528) | 1315.8 MB/s (1271–1329) | +8.3% |
| `ss-2022` | 2112.7 MB/s (1964–2143) | 1395.1 MB/s (1337–1512) | +51.4% | 2622.9 MB/s (2534–2785) | 2315.1 MB/s (2155–2429) | +13.3% |
| `ss-2022-multi` | 1690.4 MB/s (1622–1869) | - | - | 2637.4 MB/s (2522–2654) | - | - |
| `vless-plain` | 3901.4 MB/s (3642–4022) | 2641.9 MB/s (2532–2868) | +47.7% | 4111.1 MB/s (3818–4426) | 4084.1 MB/s (3895–4104) | +0.7% |
| `vless-tls-vision` | 1763.2 MB/s (1693–1772) | 1450.2 MB/s (1359–1536) | +21.6% | 2418.1 MB/s (2350–2438) | 2114.0 MB/s (2025–2199) | +14.4% |
| `vless-reality-vision` | 1217.8 MB/s (1094–1297) | - | - | 2166.2 MB/s (2021–2267) | - | - |
| `trojan-tls` | 1609.4 MB/s (1521–1700) | 1302.6 MB/s (1217–1328) | +23.5% | 2350.7 MB/s (2300–2555) | 2020.0 MB/s (1967–2117) | +16.4% |
| `hysteria2` | 543.6 MB/s (491–555) | 388.3 MB/s (368–416) | +40.0% | 547.1 MB/s (526–565) | 437.8 MB/s (435–471) | +25.0% |
| `snell-v6` | 1432.3 MB/s (1389–1490) | 937.0 MB/s (901–1113) | +52.9% | 2402.0 MB/s (2382–2497) | 1788.8 MB/s (1607–1890) | +34.3% |
