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
| `ss-aes256` | **1484.5 MB/s (1248–1592)** | 444.2 MB/s (427–458) | +234.2% | **1693.3 MB/s (1562–1906)** | 808.2 MB/s (757–824) | +109.5% | 4.39 / 5.10 ms |
| `ss-chacha20` | **894.3 MB/s (835–947)** | 410.5 MB/s (405–423) | +117.9% | **1208.8 MB/s (1073–1299)** | 711.3 MB/s (667–751) | +69.9% | 4.02 / 6.81 ms |
| `ss-2022` | **1357.6 MB/s (1239–1531)** | 978.6 MB/s (831–1012) | +38.7% | **1950.9 MB/s (1916–2010)** | 1351.6 MB/s (1257–1398) | +44.3% | 4.14 / 8.87 ms |
| `ss-2022-multi` | **1367.8 MB/s (1300–1535)** | 988.5 MB/s (934–1059) | +38.4% | **1858.3 MB/s (1682–2026)** | 1328.3 MB/s (1264–1383) | +39.9% | 4.41 / 6.19 ms |
| `vless-plain` | **3227.3 MB/s (2807–3693)** | 2209.9 MB/s (2096–2272) | +46.0% | **3884.7 MB/s (3784–3933)** | 2760.1 MB/s (2305–3191) | +40.7% | 4.47 / 6.82 ms |
| `vless-tls-vision` | **1332.4 MB/s (846–1356)** | 570.9 MB/s (557–599) | +133.4% | **1825.7 MB/s (1766–1892)** | 897.8 MB/s (875–920) | +103.4% | 6.15 / 19.20 ms |
| `vless-reality-vision` | **750.3 MB/s (691–990)** | 537.0 MB/s (508–579) | +39.7% | **1683.5 MB/s (1602–1696)** | 811.8 MB/s (773–850) | +107.4% | 10.74 / 41.18 ms |
| `trojan-tls` | **1466.7 MB/s (1359–1551)** | 584.6 MB/s (566–634) | +150.9% | **1982.6 MB/s (1865–2042)** | 955.3 MB/s (902–989) | +107.5% | 6.80 / 15.96 ms |
| `hysteria2` | **417.4 MB/s (400–422)** | 312.8 MB/s (310–323) | +33.4% | **419.4 MB/s (413–431)** | 296.7 MB/s (289–309) | +41.4% | 4.06 / 5.16 ms |
| `snell-v6` | **1295.9 MB/s (1113–1303)** | 394.2 MB/s (349–423) | +228.7% | **1779.5 MB/s (1569–1812)** | 715.1 MB/s (679–746) | +148.8% | 5.69 / 5.89 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1484.5 MB/s (1248–1592) | 623.5 MB/s (572–741) | +138.1% | 1693.3 MB/s (1562–1906) | 1243.7 MB/s (1212–1307) | +36.1% |
| `ss-chacha20` | 894.3 MB/s (835–947) | 525.0 MB/s (519–642) | +70.3% | 1208.8 MB/s (1073–1299) | 1039.6 MB/s (995–1090) | +16.3% |
| `ss-2022` | 1357.6 MB/s (1239–1531) | 986.3 MB/s (767–997) | +37.6% | 1950.9 MB/s (1916–2010) | 1515.3 MB/s (1442–1563) | +28.7% |
| `ss-2022-multi` | 1367.8 MB/s (1300–1535) | - | - | 1858.3 MB/s (1682–2026) | - | - |
| `vless-plain` | 3227.3 MB/s (2807–3693) | 2168.4 MB/s (2082–2238) | +48.8% | 3884.7 MB/s (3784–3933) | 3363.9 MB/s (3304–3428) | +15.5% |
| `vless-tls-vision` | 1332.4 MB/s (846–1356) | 831.5 MB/s (799–870) | +60.2% | 1825.7 MB/s (1766–1892) | 1451.9 MB/s (1386–1504) | +25.7% |
| `vless-reality-vision` | 750.3 MB/s (691–990) | - | - | 1683.5 MB/s (1602–1696) | - | - |
| `trojan-tls` | 1466.7 MB/s (1359–1551) | 850.1 MB/s (811–893) | +72.5% | 1982.6 MB/s (1865–2042) | 1572.2 MB/s (1504–1658) | +26.1% |
| `hysteria2` | 417.4 MB/s (400–422) | 294.9 MB/s (273–307) | +41.5% | 419.4 MB/s (413–431) | 337.1 MB/s (329–349) | +24.4% |
| `snell-v6` | 1295.9 MB/s (1113–1303) | 799.1 MB/s (643–821) | +62.2% | 1779.5 MB/s (1569–1812) | 1322.3 MB/s (1301–1369) | +34.6% |

### 4. Client Swap (`honk` client → `honk` server vs `concord` client → `honk` server)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `concord`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1484.5 MB/s (1248–1592) | 812.9 MB/s (730–910) | +82.6% | 1693.3 MB/s (1562–1906) | 1443.4 MB/s (1431–1498) | +17.3% | 4.39 / 4.80 ms |
| `ss-chacha20` | 894.3 MB/s (835–947) | 648.7 MB/s (587–754) | +37.8% | 1208.8 MB/s (1073–1299) | 1117.8 MB/s (1015–1161) | +8.1% | 4.02 / 4.47 ms |
| `ss-2022` | 1357.6 MB/s (1239–1531) | 1169.7 MB/s (1010–1199) | +16.1% | 1950.9 MB/s (1916–2010) | 1676.1 MB/s (1599–1707) | +16.4% | 4.14 / 4.29 ms |
| `ss-2022-multi` | 1367.8 MB/s (1300–1535) | 961.4 MB/s (955–1141) | +42.3% | 1858.3 MB/s (1682–2026) | 1701.8 MB/s (1590–1744) | +9.2% | 4.41 / 5.16 ms |
| `vless-plain` | 3227.3 MB/s (2807–3693) | 1576.0 MB/s (1566–1706) | +104.8% | 3884.7 MB/s (3784–3933) | 2810.3 MB/s (2457–2862) | +38.2% | 4.47 / 3.85 ms |
| `vless-tls-vision` | 1332.4 MB/s (846–1356) | 817.9 MB/s (801–860) | +62.9% | 1825.7 MB/s (1766–1892) | 1147.8 MB/s (1061–1360) | +59.1% | 6.15 / 12.19 ms |
| `vless-reality-vision` | 750.3 MB/s (691–990) | - | - | 1683.5 MB/s (1602–1696) | - | - | 10.74 / - ms |
| `trojan-tls` | 1466.7 MB/s (1359–1551) | 1003.7 MB/s (1001–1029) | +46.1% | 1982.6 MB/s (1865–2042) | 1561.1 MB/s (1536–1616) | +27.0% | 6.80 / 6.78 ms |
| `hysteria2` | 417.4 MB/s (400–422) | 400.3 MB/s (350–425) | +4.3% | 419.4 MB/s (413–431) | 413.6 MB/s (401–427) | +1.4% | 4.06 / 3.90 ms |
| `snell-v6` | 1295.9 MB/s (1113–1303) | 908.1 MB/s (894–929) | +42.7% | 1779.5 MB/s (1569–1812) | 1411.9 MB/s (1298–1422) | +26.0% | 5.69 / 5.12 ms |

### 5. Client Swap (`honk` client → `honk` server vs `sing-box` client → `honk` server)

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sing-box`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1484.5 MB/s (1248–1592) | 557.2 MB/s (502–606) | +166.4% | 1693.3 MB/s (1562–1906) | 1080.2 MB/s (1001–1100) | +56.8% | 4.39 / 3.88 ms |
| `ss-chacha20` | 894.3 MB/s (835–947) | 473.1 MB/s (447–527) | +89.0% | 1208.8 MB/s (1073–1299) | 856.2 MB/s (805–901) | +41.2% | 4.02 / 4.44 ms |
| `ss-2022` | 1357.6 MB/s (1239–1531) | 950.0 MB/s (883–1016) | +42.9% | 1950.9 MB/s (1916–2010) | 1492.8 MB/s (1333–1517) | +30.7% | 4.14 / 4.44 ms |
| `ss-2022-multi` | 1367.8 MB/s (1300–1535) | 1022.4 MB/s (1013–1035) | +33.8% | 1858.3 MB/s (1682–2026) | 1507.9 MB/s (1466–1582) | +23.2% | 4.41 / 4.86 ms |
| `vless-plain` | 3227.3 MB/s (2807–3693) | 3347.4 MB/s (2861–3733) | -3.6% | 3884.7 MB/s (3784–3933) | 3798.2 MB/s (3460–3894) | +2.3% | 4.47 / 4.77 ms |
| `vless-tls-vision` | 1332.4 MB/s (846–1356) | 597.0 MB/s (542–630) | +123.2% | 1825.7 MB/s (1766–1892) | 1159.0 MB/s (1141–1184) | +57.5% | 6.15 / 13.66 ms |
| `vless-reality-vision` | 750.3 MB/s (691–990) | - | - | 1683.5 MB/s (1602–1696) | - | - | 10.74 / - ms |
| `trojan-tls` | 1466.7 MB/s (1359–1551) | 611.9 MB/s (601–671) | +139.7% | 1982.6 MB/s (1865–2042) | 1125.9 MB/s (1042–1221) | +76.1% | 6.80 / 7.28 ms |
| `hysteria2` | 417.4 MB/s (400–422) | 308.5 MB/s (296–319) | +35.3% | 419.4 MB/s (413–431) | 293.0 MB/s (285–306) | +43.1% | 4.06 / 5.03 ms |
| `snell-v6` | 1295.9 MB/s (1113–1303) | 550.3 MB/s (478–561) | +135.5% | 1779.5 MB/s (1569–1812) | 950.2 MB/s (900–987) | +87.3% | 5.69 / 7.30 ms |
