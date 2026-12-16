## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `Intel(R) Xeon(R) Platinum 8370C CPU @ 2.80GHz` (4 vCPU, 15.6 GiB RAM, Linux/x86_64) | **Tier**: `fast`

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
| `ss-aes256` | **1739.9 MB/s (1451–1775)** | 668.8 MB/s (608–709) | +160.2% | **1797.4 MB/s (1728–1823)** | 1093.8 MB/s (914–1108) | +64.3% | 3.62 / 6.18 ms |
| `ss-chacha20` | **962.6 MB/s (758–998)** | 512.0 MB/s (470–570) | +88.0% | **1139.4 MB/s (1024–1164)** | 833.8 MB/s (822–859) | +36.6% | 3.57 / 4.47 ms |
| `ss-2022` | **1459.8 MB/s (1264–1691)** | 1274.2 MB/s (1048–1410) | +14.6% | **1835.1 MB/s (1619–1931)** | 1522.2 MB/s (1382–1573) | +20.6% | 3.88 / 5.29 ms |
| `ss-2022-multi` | **1687.2 MB/s (1476–1771)** | 1376.5 MB/s (1199–1439) | +22.6% | **1850.7 MB/s (1812–1948)** | 1408.9 MB/s (1358–1548) | +31.4% | 3.81 / 5.63 ms |
| `vless-plain` | **3449.5 MB/s (3231–3678)** | 2117.5 MB/s (2011–2217) | +62.9% | **4158.0 MB/s (3808–4263)** | 2589.5 MB/s (2387–2816) | +60.6% | 3.45 / 4.85 ms |
| `vless-tls-vision` | **1371.8 MB/s (1291–1469)** | 788.2 MB/s (740–950) | +74.0% | **1615.4 MB/s (1570–1681)** | 1094.6 MB/s (1050–1142) | +47.6% | 7.87 / 13.48 ms |
| `vless-reality-vision` | **1154.5 MB/s (1070–1525)** | 691.1 MB/s (667–737) | +67.1% | **1581.2 MB/s (1486–1611)** | 1014.7 MB/s (965–1041) | +55.8% | 8.94 / 39.65 ms |
| `trojan-tls` | **1355.9 MB/s (1317–1482)** | 796.9 MB/s (754–808) | +70.2% | **1724.6 MB/s (1631–1812)** | 1154.0 MB/s (1110–1197) | +49.4% | 9.56 / 15.85 ms |
| `hysteria2` | **477.8 MB/s (459–502)** | 328.3 MB/s (300–348) | +45.6% | **520.9 MB/s (500–535)** | 315.0 MB/s (312–321) | +65.4% | 3.56 / 4.34 ms |
| `snell-v6` | **1417.0 MB/s (1334–1573)** | 581.5 MB/s (539–665) | +143.7% | **1561.0 MB/s (1510–1596)** | 871.8 MB/s (796–925) | +79.1% | 4.87 / 4.76 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1739.9 MB/s (1451–1775) | 883.4 MB/s (862–1104) | +97.0% | 1797.4 MB/s (1728–1823) | 1522.9 MB/s (1463–1577) | +18.0% |
| `ss-chacha20` | 962.6 MB/s (758–998) | 724.8 MB/s (571–742) | +32.8% | 1139.4 MB/s (1024–1164) | 1008.6 MB/s (998–1082) | +13.0% |
| `ss-2022` | 1459.8 MB/s (1264–1691) | 1117.4 MB/s (1075–1372) | +30.6% | 1835.1 MB/s (1619–1931) | 1664.6 MB/s (1589–1760) | +10.2% |
| `ss-2022-multi` | 1687.2 MB/s (1476–1771) | - | - | 1850.7 MB/s (1812–1948) | - | - |
| `vless-plain` | 3449.5 MB/s (3231–3678) | 2468.6 MB/s (2289–2739) | +39.7% | 4158.0 MB/s (3808–4263) | 3475.0 MB/s (3105–3674) | +19.7% |
| `vless-tls-vision` | 1371.8 MB/s (1291–1469) | 1279.3 MB/s (1084–1358) | +7.2% | 1615.4 MB/s (1570–1681) | 1478.6 MB/s (1438–1590) | +9.3% |
| `vless-reality-vision` | 1154.5 MB/s (1070–1525) | - | - | 1581.2 MB/s (1486–1611) | - | - |
| `trojan-tls` | 1355.9 MB/s (1317–1482) | 1228.5 MB/s (1063–1346) | +10.4% | 1724.6 MB/s (1631–1812) | 1594.4 MB/s (1562–1662) | +8.2% |
| `hysteria2` | 477.8 MB/s (459–502) | 348.2 MB/s (291–365) | +37.2% | 520.9 MB/s (500–535) | 407.4 MB/s (401–412) | +27.9% |
| `snell-v6` | 1417.0 MB/s (1334–1573) | 865.2 MB/s (820–972) | +63.8% | 1561.0 MB/s (1510–1596) | 1407.2 MB/s (1374–1454) | +10.9% |

### 4. Client Swap (`honk` client → `honk` server vs `concord` client → `honk` server)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `concord`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1739.9 MB/s (1451–1775) | 1451.8 MB/s (1311–1506) | +19.8% | 1797.4 MB/s (1728–1823) | 1562.6 MB/s (1404–1650) | +15.0% | 3.62 / 3.54 ms |
| `ss-chacha20` | 962.6 MB/s (758–998) | 861.7 MB/s (655–897) | +11.7% | 1139.4 MB/s (1024–1164) | 1087.3 MB/s (1035–1097) | +4.8% | 3.57 / 3.74 ms |
| `ss-2022` | 1459.8 MB/s (1264–1691) | 1349.0 MB/s (1298–1387) | +8.2% | 1835.1 MB/s (1619–1931) | 1781.1 MB/s (1678–1802) | +3.0% | 3.88 / 3.46 ms |
| `ss-2022-multi` | 1687.2 MB/s (1476–1771) | 1649.0 MB/s (1310–1785) | +2.3% | 1850.7 MB/s (1812–1948) | 1743.1 MB/s (1707–1794) | +6.2% | 3.81 / 3.68 ms |
| `vless-plain` | 3449.5 MB/s (3231–3678) | 1806.5 MB/s (1231–1923) | +91.0% | 4158.0 MB/s (3808–4263) | 2576.4 MB/s (2408–2758) | +61.4% | 3.45 / 3.41 ms |
| `vless-tls-vision` | 1371.8 MB/s (1291–1469) | 1187.3 MB/s (1088–1303) | +15.5% | 1615.4 MB/s (1570–1681) | 1470.6 MB/s (1126–1595) | +9.8% | 7.87 / 11.12 ms |
| `vless-reality-vision` | 1154.5 MB/s (1070–1525) | - | - | 1581.2 MB/s (1486–1611) | - | - | 8.94 / - ms |
| `trojan-tls` | 1355.9 MB/s (1317–1482) | 1361.6 MB/s (930–1474) | -0.4% | 1724.6 MB/s (1631–1812) | 1539.1 MB/s (1167–1624) | +12.1% | 9.56 / 10.33 ms |
| `hysteria2` | 477.8 MB/s (459–502) | 450.3 MB/s (431–472) | +6.1% | 520.9 MB/s (500–535) | 477.3 MB/s (459–502) | +9.1% | 3.56 / 4.09 ms |
| `snell-v6` | 1417.0 MB/s (1334–1573) | 1384.5 MB/s (999–1390) | +2.3% | 1561.0 MB/s (1510–1596) | 1433.8 MB/s (1372–1508) | +8.9% | 4.87 / 4.19 ms |

### 5. Client Swap (`honk` client → `honk` server vs `sing-box` client → `honk` server)

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sing-box`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1739.9 MB/s (1451–1775) | 705.7 MB/s (694–795) | +146.6% | 1797.4 MB/s (1728–1823) | 1242.6 MB/s (1157–1286) | +44.6% | 3.62 / 4.25 ms |
| `ss-chacha20` | 962.6 MB/s (758–998) | 572.0 MB/s (549–657) | +68.3% | 1139.4 MB/s (1024–1164) | 922.7 MB/s (876–932) | +23.5% | 3.57 / 5.33 ms |
| `ss-2022` | 1459.8 MB/s (1264–1691) | 1351.9 MB/s (1123–1398) | +8.0% | 1835.1 MB/s (1619–1931) | 1678.6 MB/s (1463–1712) | +9.3% | 3.88 / 4.91 ms |
| `ss-2022-multi` | 1687.2 MB/s (1476–1771) | 1235.5 MB/s (1125–1344) | +36.6% | 1850.7 MB/s (1812–1948) | 1701.8 MB/s (1623–1741) | +8.7% | 3.81 / 5.70 ms |
| `vless-plain` | 3449.5 MB/s (3231–3678) | 3154.5 MB/s (2616–3312) | +9.4% | 4158.0 MB/s (3808–4263) | 3796.1 MB/s (3706–3845) | +9.5% | 3.45 / 5.10 ms |
| `vless-tls-vision` | 1371.8 MB/s (1291–1469) | 761.1 MB/s (713–805) | +80.2% | 1615.4 MB/s (1570–1681) | 1150.4 MB/s (1044–1202) | +40.4% | 7.87 / 14.44 ms |
| `vless-reality-vision` | 1154.5 MB/s (1070–1525) | - | - | 1581.2 MB/s (1486–1611) | - | - | 8.94 / - ms |
| `trojan-tls` | 1355.9 MB/s (1317–1482) | 778.6 MB/s (692–821) | +74.1% | 1724.6 MB/s (1631–1812) | 1228.9 MB/s (1140–1289) | +40.3% | 9.56 / 7.31 ms |
| `hysteria2` | 477.8 MB/s (459–502) | 368.3 MB/s (359–384) | +29.7% | 520.9 MB/s (500–535) | 325.9 MB/s (318–336) | +59.8% | 3.56 / 4.12 ms |
| `snell-v6` | 1417.0 MB/s (1334–1573) | 727.2 MB/s (598–787) | +94.9% | 1561.0 MB/s (1510–1596) | 1085.9 MB/s (1078–1118) | +43.8% | 4.87 / 5.34 ms |
