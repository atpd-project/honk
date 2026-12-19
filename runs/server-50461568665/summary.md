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
| `ss-aes256` | **2132.6 MB/s (1782–2179)** | 547.9 MB/s (524–592) | +289.2% | **2406.9 MB/s (2172–2623)** | 1089.9 MB/s (1005–1113) | +120.8% | 3.33 / 4.54 ms |
| `ss-chacha20` | **1191.2 MB/s (970–1230)** | 535.3 MB/s (519–612) | +122.5% | **1525.3 MB/s (1469–1577)** | 937.7 MB/s (900–960) | +62.7% | 3.93 / 5.18 ms |
| `ss-2022` | **2139.8 MB/s (1837–2263)** | 1241.7 MB/s (1059–1277) | +72.3% | **2756.9 MB/s (2659–2834)** | 1703.4 MB/s (1685–1886) | +61.8% | 3.27 / 6.28 ms |
| `ss-2022-multi` | **2182.6 MB/s (2099–2234)** | 1213.2 MB/s (1016–1303) | +79.9% | **2756.1 MB/s (2703–2820)** | 1681.8 MB/s (1625–1853) | +63.9% | 3.12 / 4.13 ms |
| `vless-plain` | **4320.9 MB/s (3847–4605)** | 2692.0 MB/s (2569–2725) | +60.5% | **4447.1 MB/s (3682–4666)** | 3391.8 MB/s (3224–3637) | +31.1% | 3.05 / 3.75 ms |
| `vless-tls-vision` | **1677.8 MB/s (1673–1825)** | 710.7 MB/s (696–752) | +136.1% | **2424.8 MB/s (2359–2495)** | 1069.2 MB/s (1031–1142) | +126.8% | 7.96 / 15.33 ms |
| `vless-reality-vision` | **1121.0 MB/s (933–1246)** | 708.3 MB/s (674–772) | +58.3% | **2210.5 MB/s (2138–2266)** | 1100.3 MB/s (1075–1199) | +100.9% | 7.14 / 29.17 ms |
| `trojan-tls` | **2021.5 MB/s (2001–2138)** | 738.4 MB/s (713–774) | +173.7% | **2646.2 MB/s (2584–2717)** | 1271.7 MB/s (1209–1286) | +108.1% | 7.42 / 13.75 ms |
| `hysteria2` | **528.4 MB/s (489–571)** | 401.6 MB/s (386–425) | +31.6% | **550.6 MB/s (546–565)** | 374.2 MB/s (358–384) | +47.1% | 3.22 / 4.25 ms |
| `snell-v6` | **1557.0 MB/s (1526–1648)** | 467.0 MB/s (450–500) | +233.4% | **2259.7 MB/s (2217–2462)** | 948.8 MB/s (914–969) | +138.2% | 3.87 / 5.17 ms |
| `vmess` | **1046.6 MB/s (1015–1393)** | 620.2 MB/s (596–667) | +68.8% | **1902.7 MB/s (1745–1915)** | 1156.9 MB/s (1090–1179) | +64.5% | 3.68 / 4.74 ms |
| `anytls` | **1189.3 MB/s (1141–1228)** | 822.4 MB/s (778–958) | +44.6% | **1639.6 MB/s (1526–1738)** | 1340.8 MB/s (1161–1568) | +22.3% | 3.05 / 9.93 ms |
| `tuic` | **382.9 MB/s (358–435)** | 400.5 MB/s (390–427) | -4.4% | **411.4 MB/s (393–429)** | 393.4 MB/s (385–413) | +4.6% | 3.32 / 3.71 ms |
| `naive` | **1298.5 MB/s (1113–1346)** | 452.0 MB/s (446–461) | +187.3% | **1420.3 MB/s (1371–1446)** | 575.7 MB/s (556–814) | +146.7% | 3.57 / 5.62 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2132.6 MB/s (1782–2179) | 960.0 MB/s (936–1002) | +122.1% | 2406.9 MB/s (2172–2623) | 1945.9 MB/s (1819–2119) | +23.7% |
| `ss-chacha20` | 1191.2 MB/s (970–1230) | 674.8 MB/s (616–781) | +76.5% | 1525.3 MB/s (1469–1577) | 1332.3 MB/s (1293–1358) | +14.5% |
| `ss-2022` | 2139.8 MB/s (1837–2263) | 1212.5 MB/s (1165–1269) | +76.5% | 2756.9 MB/s (2659–2834) | 2274.4 MB/s (2189–2349) | +21.2% |
| `ss-2022-multi` | 2182.6 MB/s (2099–2234) | - | - | 2756.1 MB/s (2703–2820) | - | - |
| `vless-plain` | 4320.9 MB/s (3847–4605) | 2843.5 MB/s (2705–3135) | +52.0% | 4447.1 MB/s (3682–4666) | 4263.3 MB/s (4156–4371) | +4.3% |
| `vless-tls-vision` | 1677.8 MB/s (1673–1825) | 1514.1 MB/s (1416–1549) | +10.8% | 2424.8 MB/s (2359–2495) | 2125.3 MB/s (2119–2146) | +14.1% |
| `vless-reality-vision` | 1121.0 MB/s (933–1246) | - | - | 2210.5 MB/s (2138–2266) | - | - |
| `trojan-tls` | 2021.5 MB/s (2001–2138) | 1452.2 MB/s (1251–1519) | +39.2% | 2646.2 MB/s (2584–2717) | 2364.0 MB/s (2264–2434) | +11.9% |
| `hysteria2` | 528.4 MB/s (489–571) | 409.8 MB/s (394–425) | +29.0% | 550.6 MB/s (546–565) | 481.8 MB/s (462–494) | +14.3% |
| `snell-v6` | 1557.0 MB/s (1526–1648) | 1057.0 MB/s (929–1212) | +47.3% | 2259.7 MB/s (2217–2462) | 1912.4 MB/s (1790–2071) | +18.2% |
| `vmess` | 1046.6 MB/s (1015–1393) | - | - | 1902.7 MB/s (1745–1915) | - | - |
| `anytls` | 1189.3 MB/s (1141–1228) | - | - | 1639.6 MB/s (1526–1738) | - | - |
| `tuic` | 382.9 MB/s (358–435) | - | - | 411.4 MB/s (393–429) | - | - |
| `naive` | 1298.5 MB/s (1113–1346) | - | - | 1420.3 MB/s (1371–1446) | - | - |

### 4. Client Swap (`honk` client → `honk` server vs `concord` client → `honk` server)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `concord`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2132.6 MB/s (1782–2179) | 1316.1 MB/s (1237–1341) | +62.0% | 2406.9 MB/s (2172–2623) | 2238.7 MB/s (2130–2266) | +7.5% | 3.33 / 3.33 ms |
| `ss-chacha20` | 1191.2 MB/s (970–1230) | 901.7 MB/s (751–1019) | +32.1% | 1525.3 MB/s (1469–1577) | 1418.5 MB/s (1324–1484) | +7.5% | 3.93 / 3.15 ms |
| `ss-2022` | 2139.8 MB/s (1837–2263) | 1951.1 MB/s (1922–1978) | +9.7% | 2756.9 MB/s (2659–2834) | 2526.0 MB/s (2331–2621) | +9.1% | 3.27 / 3.58 ms |
| `ss-2022-multi` | 2182.6 MB/s (2099–2234) | 1646.8 MB/s (1440–1722) | +32.5% | 2756.1 MB/s (2703–2820) | 2565.2 MB/s (2545–2695) | +7.4% | 3.12 / 3.38 ms |
| `vless-plain` | 4320.9 MB/s (3847–4605) | 2173.6 MB/s (2126–2192) | +98.8% | 4447.1 MB/s (3682–4666) | 3386.6 MB/s (3308–3591) | +31.3% | 3.05 / 3.18 ms |
| `vless-tls-vision` | 1677.8 MB/s (1673–1825) | 1248.4 MB/s (1232–1279) | +34.4% | 2424.8 MB/s (2359–2495) | 1979.8 MB/s (1956–2048) | +22.5% | 7.96 / 6.33 ms |
| `vless-reality-vision` | 1121.0 MB/s (933–1246) | - | - | 2210.5 MB/s (2138–2266) | - | - | 7.14 / - ms |
| `trojan-tls` | 2021.5 MB/s (2001–2138) | 1605.7 MB/s (1598–1661) | +25.9% | 2646.2 MB/s (2584–2717) | 2378.1 MB/s (2139–2409) | +11.3% | 7.42 / 8.91 ms |
| `hysteria2` | 528.4 MB/s (489–571) | 555.3 MB/s (485–564) | -4.8% | 550.6 MB/s (546–565) | 518.3 MB/s (515–543) | +6.2% | 3.22 / 3.46 ms |
| `snell-v6` | 1557.0 MB/s (1526–1648) | 1194.9 MB/s (1183–1334) | +30.3% | 2259.7 MB/s (2217–2462) | 2043.7 MB/s (1900–2084) | +10.6% | 3.87 / 4.65 ms |
| `vmess` | 1046.6 MB/s (1015–1393) | - | - | 1902.7 MB/s (1745–1915) | - | - | 3.68 / - ms |
| `anytls` | 1189.3 MB/s (1141–1228) | - | - | 1639.6 MB/s (1526–1738) | - | - | 3.05 / - ms |
| `tuic` | 382.9 MB/s (358–435) | - | - | 411.4 MB/s (393–429) | - | - | 3.32 / - ms |
| `naive` | 1298.5 MB/s (1113–1346) | - | - | 1420.3 MB/s (1371–1446) | - | - | 3.57 / - ms |

### 5. Client Swap (`honk` client → `honk` server vs `sing-box` client → `honk` server)

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sing-box`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2132.6 MB/s (1782–2179) | 700.4 MB/s (660–740) | +204.5% | 2406.9 MB/s (2172–2623) | 1398.3 MB/s (1373–1482) | +72.1% | 3.33 / 4.02 ms |
| `ss-chacha20` | 1191.2 MB/s (970–1230) | 588.2 MB/s (567–675) | +102.5% | 1525.3 MB/s (1469–1577) | 1123.3 MB/s (978–1214) | +35.8% | 3.93 / 3.82 ms |
| `ss-2022` | 2139.8 MB/s (1837–2263) | 1244.3 MB/s (1215–1274) | +72.0% | 2756.9 MB/s (2659–2834) | 2049.8 MB/s (1953–2111) | +34.5% | 3.27 / 3.41 ms |
| `ss-2022-multi` | 2182.6 MB/s (2099–2234) | 1341.0 MB/s (1236–1384) | +62.8% | 2756.1 MB/s (2703–2820) | 2015.7 MB/s (1721–2194) | +36.7% | 3.12 / 5.12 ms |
| `vless-plain` | 4320.9 MB/s (3847–4605) | 4315.7 MB/s (4243–4559) | +0.1% | 4447.1 MB/s (3682–4666) | 4728.2 MB/s (4532–4812) | -5.9% | 3.05 / 4.09 ms |
| `vless-tls-vision` | 1677.8 MB/s (1673–1825) | 773.1 MB/s (730–796) | +117.0% | 2424.8 MB/s (2359–2495) | 1547.7 MB/s (1373–1695) | +56.7% | 7.96 / 10.43 ms |
| `vless-reality-vision` | 1121.0 MB/s (933–1246) | - | - | 2210.5 MB/s (2138–2266) | - | - | 7.14 / - ms |
| `trojan-tls` | 2021.5 MB/s (2001–2138) | 735.9 MB/s (723–760) | +174.7% | 2646.2 MB/s (2584–2717) | 1407.9 MB/s (1380–1507) | +88.0% | 7.42 / 10.19 ms |
| `hysteria2` | 528.4 MB/s (489–571) | 425.7 MB/s (405–441) | +24.1% | 550.6 MB/s (546–565) | 377.8 MB/s (368–390) | +45.7% | 3.22 / 3.23 ms |
| `snell-v6` | 1557.0 MB/s (1526–1648) | 618.7 MB/s (571–711) | +151.6% | 2259.7 MB/s (2217–2462) | 1240.7 MB/s (1223–1384) | +82.1% | 3.87 / 3.68 ms |
| `vmess` | 1046.6 MB/s (1015–1393) | 689.0 MB/s (600–715) | +51.9% | 1902.7 MB/s (1745–1915) | 1254.4 MB/s (1199–1376) | +51.7% | 3.68 / 7.21 ms |
| `anytls` | 1189.3 MB/s (1141–1228) | 797.2 MB/s (767–812) | +49.2% | 1639.6 MB/s (1526–1738) | 1329.3 MB/s (1253–1383) | +23.3% | 3.05 / 4.68 ms |
| `tuic` | 382.9 MB/s (358–435) | 317.2 MB/s (309–322) | +20.7% | 411.4 MB/s (393–429) | 320.6 MB/s (272–337) | +28.3% | 3.32 / 3.14 ms |
| `naive` | 1298.5 MB/s (1113–1346) | - | - | 1420.3 MB/s (1371–1446) | - | - | 3.57 / - ms |
