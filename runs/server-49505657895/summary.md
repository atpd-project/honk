## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `AMD EPYC 7763 64-Core Processor` (4 vCPU, 15.6 GiB RAM, Linux/x86_64) | **Tier**: `fast`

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
| `ss-aes256` | **1303.8 MB/s (1270–1525)** | 411.6 MB/s (404–427) | +216.8% | **1762.8 MB/s (1627–1885)** | 821.6 MB/s (753–840) | +114.6% | 3.95 / 7.00 ms |
| `ss-chacha20` | **936.7 MB/s (800–968)** | 432.8 MB/s (393–458) | +116.5% | **1099.5 MB/s (1073–1305)** | 720.5 MB/s (669–730) | +52.6% | 4.79 / 5.26 ms |
| `ss-2022` | **1237.2 MB/s (1134–1390)** | 947.8 MB/s (813–1031) | +30.5% | **1919.5 MB/s (1618–1972)** | 1370.3 MB/s (1300–1424) | +40.1% | 4.20 / 6.53 ms |
| `ss-2022-multi` | **1320.0 MB/s (1240–1579)** | 831.8 MB/s (793–901) | +58.7% | **1954.3 MB/s (1833–2028)** | 1047.1 MB/s (997–1145) | +86.6% | 4.65 / 11.48 ms |
| `vless-plain` | **2362.9 MB/s (2224–2486)** | 2001.1 MB/s (1988–2182) | +18.1% | **3095.2 MB/s (2802–3434)** | 2739.6 MB/s (2065–3011) | +13.0% | 3.59 / 6.36 ms |
| `vless-tls-vision` | **1212.3 MB/s (1130–1294)** | 513.8 MB/s (454–561) | +135.9% | **1884.9 MB/s (1870–1925)** | 858.7 MB/s (815–901) | +119.5% | 9.57 / 17.99 ms |
| `vless-reality-vision` | **774.3 MB/s (735–1071)** | 493.2 MB/s (467–524) | +57.0% | **1575.9 MB/s (1487–1695)** | 821.2 MB/s (797–910) | +91.9% | 9.50 / 37.48 ms |
| `trojan-tls` | **1119.2 MB/s (987–1182)** | 556.2 MB/s (532–584) | +101.2% | **1781.2 MB/s (1661–1828)** | 886.4 MB/s (845–990) | +100.9% | 5.82 / 12.29 ms |
| `hysteria2` | **327.1 MB/s (309–332)** | 257.6 MB/s (244–265) | +27.0% | **345.9 MB/s (339–359)** | 263.3 MB/s (258–284) | +31.3% | 4.09 / 6.42 ms |
| `snell-v6` | **957.0 MB/s (950–1113)** | 378.8 MB/s (352–402) | +152.7% | **1815.9 MB/s (1766–1848)** | 680.3 MB/s (636–704) | +166.9% | 4.47 / 6.83 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1303.8 MB/s (1270–1525) | 524.2 MB/s (511–799) | +148.7% | 1762.8 MB/s (1627–1885) | 1274.9 MB/s (1141–1313) | +38.3% |
| `ss-chacha20` | 936.7 MB/s (800–968) | 515.8 MB/s (477–706) | +81.6% | 1099.5 MB/s (1073–1305) | 1077.5 MB/s (1012–1143) | +2.0% |
| `ss-2022` | 1237.2 MB/s (1134–1390) | 777.0 MB/s (747–1069) | +59.2% | 1919.5 MB/s (1618–1972) | 1484.5 MB/s (1442–1622) | +29.3% |
| `ss-2022-multi` | 1320.0 MB/s (1240–1579) | - | - | 1954.3 MB/s (1833–2028) | - | - |
| `vless-plain` | 2362.9 MB/s (2224–2486) | 1880.2 MB/s (1801–2050) | +25.7% | 3095.2 MB/s (2802–3434) | 3008.1 MB/s (2844–3370) | +2.9% |
| `vless-tls-vision` | 1212.3 MB/s (1130–1294) | 1052.5 MB/s (882–1086) | +15.2% | 1884.9 MB/s (1870–1925) | 1454.8 MB/s (1432–1468) | +29.6% |
| `vless-reality-vision` | 774.3 MB/s (735–1071) | - | - | 1575.9 MB/s (1487–1695) | - | - |
| `trojan-tls` | 1119.2 MB/s (987–1182) | 1005.8 MB/s (756–1093) | +11.3% | 1781.2 MB/s (1661–1828) | 1459.9 MB/s (1398–1517) | +22.0% |
| `hysteria2` | 327.1 MB/s (309–332) | 257.7 MB/s (242–263) | +26.9% | 345.9 MB/s (339–359) | 310.7 MB/s (306–313) | +11.3% |
| `snell-v6` | 957.0 MB/s (950–1113) | 854.6 MB/s (588–892) | +12.0% | 1815.9 MB/s (1766–1848) | 1327.2 MB/s (1295–1369) | +36.8% |
