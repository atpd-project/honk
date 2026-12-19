## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `Intel(R) Xeon(R) 6975P-C` (4 vCPU, 15.3 GiB RAM, Linux/x86_64) | **Tier**: `fast`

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
| `vmess` | **PASS** | 64 KiB SHA-256 verified |
| `anytls` | **PASS** | 64 KiB SHA-256 verified |
| `tuic` | **PASS** | 64 KiB SHA-256 verified |
| `naive` | **PASS** | 64 KiB SHA-256 verified |
| `mixed-udp` | **PASS** | SOCKS5 UDP echo verified |
| `ss-aes256-udp` | **PASS** | SOCKS5 UDP echo verified |
| `ss-2022-udp` | **PASS** | SOCKS5 UDP echo verified |
| `vless-plain-udp` | **PASS** | SOCKS5 UDP echo verified |
| `trojan-tls-udp` | **PASS** | SOCKS5 UDP echo verified |
| `hysteria2-udp` | **PASS** | SOCKS5 UDP echo verified |
| `vmess-udp` | **PASS** | SOCKS5 UDP echo verified |
| `anytls-udp` | **PASS** | SOCKS5 UDP echo verified |
| `tuic-udp` | **PASS** | SOCKS5 UDP echo verified |
| `routing-block` | **PASS** | domain(suffix: blocked.invalid) rejected |
| `vless-reality-fallback` | **PASS** | unauthorized TLS spliced to fallback_dest |
| `shadowtls-v3-fallback` | **PASS** | unauthorized TLS spliced to handshake_dest |

### 2. End-to-End Speed Comparison (`honk↔honk` vs `sing-box↔sing-box`)

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **2494.7 MB/s (2280–2534)** | 1220.4 MB/s (1077–1319) | +104.4% | **2907.6 MB/s (2757–3368)** | 1881.7 MB/s (1758–1900) | +54.5% | 2.29 / 4.23 ms |
| `ss-chacha20` | **1265.0 MB/s (981–1333)** | 890.2 MB/s (867–978) | +42.1% | **1492.8 MB/s (1359–1566)** | 1270.8 MB/s (1247–1375) | +17.5% | 2.29 / 2.79 ms |
| `ss-2022` | **1674.8 MB/s (1616–1813)** | 1730.6 MB/s (1486–1941) | -3.2% | **2812.7 MB/s (2482–2875)** | 2371.2 MB/s (2142–2492) | +18.6% | 2.20 / 3.18 ms |
| `ss-2022-multi` | **1789.5 MB/s (1717–2159)** | 1632.5 MB/s (1496–1924) | +9.6% | **2709.2 MB/s (2321–2928)** | 2385.3 MB/s (2259–2532) | +13.6% | 2.26 / 3.77 ms |
| `vless-plain` | **4387.8 MB/s (3968–5444)** | 3180.6 MB/s (2794–3525) | +38.0% | **6311.4 MB/s (5983–6478)** | 4306.0 MB/s (4037–4670) | +46.6% | 2.47 / 2.83 ms |
| `vless-tls-vision` | **2203.1 MB/s (1974–2606)** | 1253.3 MB/s (1167–1478) | +75.8% | **2901.3 MB/s (2791–3040)** | 1799.5 MB/s (1750–1928) | +61.2% | 5.21 / 12.00 ms |
| `vless-reality-vision` | **1985.9 MB/s (1868–2006)** | 1136.2 MB/s (1096–1370) | +74.8% | **2865.0 MB/s (2756–3016)** | 1624.1 MB/s (1510–1724) | +76.4% | 6.85 / 16.98 ms |
| `trojan-tls` | **2325.9 MB/s (2052–2740)** | 1307.0 MB/s (1254–1472) | +78.0% | **3205.5 MB/s (3084–3223)** | 1878.1 MB/s (1830–1998) | +70.7% | 3.91 / 7.04 ms |
| `hysteria2` | **914.0 MB/s (746–944)** | 528.8 MB/s (506–575) | +72.8% | **905.0 MB/s (866–967)** | 497.8 MB/s (495–516) | +81.8% | 2.45 / 3.16 ms |
| `snell-v6` | **2218.4 MB/s (1982–2323)** | 999.0 MB/s (938–1089) | +122.1% | **2773.9 MB/s (2655–2876)** | 1559.9 MB/s (1463–1592) | +77.8% | 2.68 / 3.31 ms |
| `vmess` | **1637.6 MB/s (1481–1807)** | 1118.8 MB/s (1085–1257) | +46.4% | **2618.2 MB/s (2404–2665)** | 1811.5 MB/s (1654–1975) | +44.5% | 2.43 / 5.79 ms |
| `anytls` | **1638.7 MB/s (1502–1703)** | 1301.7 MB/s (1259–1551) | +25.9% | **2121.7 MB/s (1958–2158)** | 2016.9 MB/s (1932–2236) | +5.2% | 2.29 / 8.90 ms |
| `tuic` | **640.6 MB/s (587–662)** | 551.7 MB/s (379–575) | +16.1% | **650.8 MB/s (632–662)** | 487.0 MB/s (475–497) | +33.6% | 2.25 / 3.16 ms |
| `naive` | **1776.0 MB/s (1487–1823)** | 873.4 MB/s (826–886) | +103.3% | **1948.7 MB/s (1688–2005)** | 1026.6 MB/s (948–1067) | +89.8% | 2.69 / 4.16 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2494.7 MB/s (2280–2534) | 1373.5 MB/s (1371–1401) | +81.6% | 2907.6 MB/s (2757–3368) | 2601.6 MB/s (2514–2608) | +11.8% |
| `ss-chacha20` | 1265.0 MB/s (981–1333) | 1057.9 MB/s (844–1076) | +19.6% | 1492.8 MB/s (1359–1566) | 1519.3 MB/s (1447–1528) | -1.7% |
| `ss-2022` | 1674.8 MB/s (1616–1813) | 2024.0 MB/s (1788–2121) | -17.3% | 2812.7 MB/s (2482–2875) | 2706.6 MB/s (2585–2739) | +3.9% |
| `ss-2022-multi` | 1789.5 MB/s (1717–2159) | - | - | 2709.2 MB/s (2321–2928) | - | - |
| `vless-plain` | 4387.8 MB/s (3968–5444) | 3800.8 MB/s (3318–4611) | +15.4% | 6311.4 MB/s (5983–6478) | 5776.3 MB/s (5085–5895) | +9.3% |
| `vless-tls-vision` | 2203.1 MB/s (1974–2606) | 1937.1 MB/s (1652–2233) | +13.7% | 2901.3 MB/s (2791–3040) | 2616.8 MB/s (2535–2851) | +10.9% |
| `vless-reality-vision` | 1985.9 MB/s (1868–2006) | - | - | 2865.0 MB/s (2756–3016) | - | - |
| `trojan-tls` | 2325.9 MB/s (2052–2740) | 1897.9 MB/s (1846–1986) | +22.5% | 3205.5 MB/s (3084–3223) | 2889.7 MB/s (2644–3003) | +10.9% |
| `hysteria2` | 914.0 MB/s (746–944) | 648.7 MB/s (638–656) | +40.9% | 905.0 MB/s (866–967) | 687.4 MB/s (679–693) | +31.7% |
| `snell-v6` | 2218.4 MB/s (1982–2323) | 1332.0 MB/s (1244–1405) | +66.5% | 2773.9 MB/s (2655–2876) | 2262.0 MB/s (2224–2283) | +22.6% |
| `vmess` | 1637.6 MB/s (1481–1807) | - | - | 2618.2 MB/s (2404–2665) | - | - |
| `anytls` | 1638.7 MB/s (1502–1703) | - | - | 2121.7 MB/s (1958–2158) | - | - |
| `tuic` | 640.6 MB/s (587–662) | - | - | 650.8 MB/s (632–662) | - | - |
| `naive` | 1776.0 MB/s (1487–1823) | - | - | 1948.7 MB/s (1688–2005) | - | - |

### 4. Client Swap (`honk` client → `honk` server vs `concord` client → `honk` server)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `concord`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2494.7 MB/s (2280–2534) | 1813.6 MB/s (1762–2018) | +37.6% | 2907.6 MB/s (2757–3368) | 2885.2 MB/s (2715–3038) | +0.8% | 2.29 / 2.14 ms |
| `ss-chacha20` | 1265.0 MB/s (981–1333) | 929.0 MB/s (865–1246) | +36.2% | 1492.8 MB/s (1359–1566) | 1479.1 MB/s (1420–1546) | +0.9% | 2.29 / 2.29 ms |
| `ss-2022` | 1674.8 MB/s (1616–1813) | 2149.3 MB/s (1993–2184) | -22.1% | 2812.7 MB/s (2482–2875) | 3068.0 MB/s (2758–3147) | -8.3% | 2.20 / 2.57 ms |
| `ss-2022-multi` | 1789.5 MB/s (1717–2159) | 2377.1 MB/s (2262–2854) | -24.7% | 2709.2 MB/s (2321–2928) | 3039.5 MB/s (3002–3246) | -10.9% | 2.26 / 2.36 ms |
| `vless-plain` | 4387.8 MB/s (3968–5444) | 3126.9 MB/s (2066–3432) | +40.3% | 6311.4 MB/s (5983–6478) | 4311.7 MB/s (3935–4476) | +46.4% | 2.47 / 2.24 ms |
| `vless-tls-vision` | 2203.1 MB/s (1974–2606) | 1778.5 MB/s (1675–2030) | +23.9% | 2901.3 MB/s (2791–3040) | 2635.4 MB/s (2564–2703) | +10.1% | 5.21 / 6.09 ms |
| `vless-reality-vision` | 1985.9 MB/s (1868–2006) | - | - | 2865.0 MB/s (2756–3016) | - | - | 6.85 / - ms |
| `trojan-tls` | 2325.9 MB/s (2052–2740) | 2068.3 MB/s (1971–2356) | +12.5% | 3205.5 MB/s (3084–3223) | 2729.5 MB/s (2647–2926) | +17.4% | 3.91 / 5.87 ms |
| `hysteria2` | 914.0 MB/s (746–944) | 828.9 MB/s (736–880) | +10.3% | 905.0 MB/s (866–967) | 828.2 MB/s (724–837) | +9.3% | 2.45 / 2.34 ms |
| `snell-v6` | 2218.4 MB/s (1982–2323) | 1781.7 MB/s (1525–2053) | +24.5% | 2773.9 MB/s (2655–2876) | 2372.1 MB/s (2303–2545) | +16.9% | 2.68 / 2.43 ms |
| `vmess` | 1637.6 MB/s (1481–1807) | - | - | 2618.2 MB/s (2404–2665) | - | - | 2.43 / - ms |
| `anytls` | 1638.7 MB/s (1502–1703) | - | - | 2121.7 MB/s (1958–2158) | - | - | 2.29 / - ms |
| `tuic` | 640.6 MB/s (587–662) | - | - | 650.8 MB/s (632–662) | - | - | 2.25 / - ms |
| `naive` | 1776.0 MB/s (1487–1823) | - | - | 1948.7 MB/s (1688–2005) | - | - | 2.69 / - ms |

### 5. Client Swap (`honk` client → `honk` server vs `sing-box` client → `honk` server)

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sing-box`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2494.7 MB/s (2280–2534) | 1270.4 MB/s (1217–1487) | +96.4% | 2907.6 MB/s (2757–3368) | 2104.7 MB/s (1933–2364) | +38.1% | 2.29 / 2.83 ms |
| `ss-chacha20` | 1265.0 MB/s (981–1333) | 787.0 MB/s (770–957) | +60.7% | 1492.8 MB/s (1359–1566) | 1378.1 MB/s (1346–1425) | +8.3% | 2.29 / 2.80 ms |
| `ss-2022` | 1674.8 MB/s (1616–1813) | 1773.0 MB/s (1632–1833) | -5.5% | 2812.7 MB/s (2482–2875) | 2787.6 MB/s (2721–2935) | +0.9% | 2.20 / 2.78 ms |
| `ss-2022-multi` | 1789.5 MB/s (1717–2159) | 1802.3 MB/s (1675–2027) | -0.7% | 2709.2 MB/s (2321–2928) | 2758.3 MB/s (2478–2786) | -1.8% | 2.26 / 2.97 ms |
| `vless-plain` | 4387.8 MB/s (3968–5444) | 4620.9 MB/s (4421–5151) | -5.0% | 6311.4 MB/s (5983–6478) | 6083.5 MB/s (5687–6275) | +3.7% | 2.47 / 2.69 ms |
| `vless-tls-vision` | 2203.1 MB/s (1974–2606) | 1317.8 MB/s (1291–1426) | +67.2% | 2901.3 MB/s (2791–3040) | 2114.7 MB/s (2062–2280) | +37.2% | 5.21 / 10.41 ms |
| `vless-reality-vision` | 1985.9 MB/s (1868–2006) | - | - | 2865.0 MB/s (2756–3016) | - | - | 6.85 / - ms |
| `trojan-tls` | 2325.9 MB/s (2052–2740) | 1374.9 MB/s (1321–1397) | +69.2% | 3205.5 MB/s (3084–3223) | 2198.4 MB/s (2078–2303) | +45.8% | 3.91 / 11.42 ms |
| `hysteria2` | 914.0 MB/s (746–944) | 609.7 MB/s (547–612) | +49.9% | 905.0 MB/s (866–967) | 517.4 MB/s (506–529) | +74.9% | 2.45 / 2.70 ms |
| `snell-v6` | 2218.4 MB/s (1982–2323) | 1185.0 MB/s (1126–1193) | +87.2% | 2773.9 MB/s (2655–2876) | 1926.6 MB/s (1850–2081) | +44.0% | 2.68 / 3.20 ms |
| `vmess` | 1637.6 MB/s (1481–1807) | 1248.0 MB/s (1180–1327) | +31.2% | 2618.2 MB/s (2404–2665) | 2109.5 MB/s (2069–2151) | +24.1% | 2.43 / 3.14 ms |
| `anytls` | 1638.7 MB/s (1502–1703) | 1268.0 MB/s (1174–1311) | +29.2% | 2121.7 MB/s (1958–2158) | 1871.3 MB/s (1832–2012) | +13.4% | 2.29 / 5.21 ms |
| `tuic` | 640.6 MB/s (587–662) | 489.4 MB/s (486–502) | +30.9% | 650.8 MB/s (632–662) | 483.9 MB/s (474–495) | +34.5% | 2.25 / 3.23 ms |
| `naive` | 1776.0 MB/s (1487–1823) | - | - | 1948.7 MB/s (1688–2005) | - | - | 2.69 / - ms |
