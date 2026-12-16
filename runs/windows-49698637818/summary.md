## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `15.52 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`) | **concord.exe**: `43.17 MiB`
- **Runner**: `INTEL(R) XEON(R) PLATINUM 8573C` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `fast`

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

### 2. Dual-End Self-Hosting Comparison (`honk.exe↔honk.exe` vs `sing-box.exe↔sing-box.exe`)

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **888.3 MB/s (710–1082)** | 340.9 MB/s (266–490) | +160.6% | **1186.1 MB/s (1016–1277)** | 735.7 MB/s (690–762) | +61.2% | 1.66 / 2.13 ms |
| `ss-chacha20` | **561.8 MB/s (547–677)** | 280.5 MB/s (276–371) | +100.3% | **861.3 MB/s (817–950)** | 593.1 MB/s (570–610) | +45.2% | 1.45 / 13.84 ms |
| `ss-2022` | **1176.7 MB/s (873–1271)** | 475.3 MB/s (286–603) | +147.6% | **1442.5 MB/s (1331–1603)** | 1344.1 MB/s (1178–1434) | +7.3% | 1.52 / 15.58 ms |
| `vless-plain` | **1198.1 MB/s (952–1901)** | 633.2 MB/s (565–798) | +89.2% | **2217.5 MB/s (1693–2340)** | 1660.8 MB/s (1479–2179) | +33.5% | 6.65 / 14.91 ms |
| `vless-tls-vision` | **754.2 MB/s (698–1086)** | 415.4 MB/s (401–571) | +81.6% | **1252.9 MB/s (1160–1298)** | 818.6 MB/s (765–841) | +53.1% | 5.42 / 2.96 ms |
| `trojan-tls` | **382.7 MB/s (331–615)** | 469.6 MB/s (272–513) | -18.5% | **1178.8 MB/s (723–1346)** | 827.0 MB/s (726–854) | +42.6% | 5.46 / 15.09 ms |
| `hysteria2` | **210.7 MB/s (187–229)** | 95.9 MB/s (81–100) | +119.7% | **212.7 MB/s (189–216)** | 139.8 MB/s (138–143) | +52.2% | 11.25 / 13.46 ms |
| `snell-v6` | **331.4 MB/s (289–360)** | 413.4 MB/s (339–433) | -19.8% | **1431.7 MB/s (1071–1452)** | 626.3 MB/s (603–672) | +128.6% | 1.67 / 12.83 ms |

### 3. Windows Client Speed Comparison (`honk.exe` vs `sing-box.exe` client, `shared honk.exe backend`)

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **888.3 MB/s (710–1082)** | 505.8 MB/s (438–536) | +75.6% | **1186.1 MB/s (1016–1277)** | 794.7 MB/s (743–821) | +49.3% | 1.66 / 12.06 ms |
| `ss-chacha20` | **561.8 MB/s (547–677)** | 395.4 MB/s (371–413) | +42.1% | **861.3 MB/s (817–950)** | 635.6 MB/s (591–639) | +35.5% | 1.45 / 11.95 ms |
| `ss-2022` | **1176.7 MB/s (873–1271)** | 617.4 MB/s (397–741) | +90.6% | **1442.5 MB/s (1331–1603)** | 1245.7 MB/s (1161–1321) | +15.8% | 1.52 / 11.90 ms |
| `vless-plain` | **1198.1 MB/s (952–1901)** | 479.5 MB/s (357–686) | +149.9% | **2217.5 MB/s (1693–2340)** | 1980.2 MB/s (1573–2032) | +12.0% | 6.65 / 12.01 ms |
| `vless-tls-vision` | **754.2 MB/s (698–1086)** | 540.0 MB/s (441–652) | +39.7% | **1252.9 MB/s (1160–1298)** | 730.4 MB/s (690–826) | +71.5% | 5.42 / 4.92 ms |
| `trojan-tls` | **382.7 MB/s (331–615)** | 278.2 MB/s (246–322) | +37.6% | **1178.8 MB/s (723–1346)** | 697.0 MB/s (631–741) | +69.1% | 5.46 / 13.61 ms |
| `hysteria2` | **210.7 MB/s (187–229)** | 219.4 MB/s (209–223) | -4.0% | **212.7 MB/s (189–216)** | 245.1 MB/s (236–252) | -13.2% | 11.25 / 11.52 ms |
| `snell-v6` | **331.4 MB/s (289–360)** | 301.5 MB/s (192–350) | +9.9% | **1431.7 MB/s (1071–1452)** | 668.9 MB/s (640–680) | +114.0% | 1.67 / 7.24 ms |

### 4. Client Latency Breakdown (`shared honk.exe backend`, sequential p50)

`connect` = SOCKS5 CONNECT to reply; `total` = SOCKS5 request end-to-end latency.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) |
| :--- | ---: | ---: |
| `ss-aes256` | 0.73 / 10.96 ms | 1.66 / 12.06 ms |
| `ss-chacha20` | 0.63 / 10.90 ms | 1.45 / 11.95 ms |
| `ss-2022` | 0.63 / 10.98 ms | 1.52 / 11.90 ms |
| `vless-plain` | 5.71 / 10.96 ms | 6.65 / 12.01 ms |
| `vless-tls-vision` | 4.45 / 3.64 ms | 5.42 / 4.92 ms |
| `trojan-tls` | 4.50 / 12.58 ms | 5.46 / 13.61 ms |
| `hysteria2` | 10.07 / 10.17 ms | 11.25 / 11.52 ms |
| `snell-v6` | 0.67 / 5.85 ms | 1.67 / 7.24 ms |

### 5. Windows Client Speed Comparison (`honk.exe` vs `concord.exe` client, `shared honk.exe backend`)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `cc`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **888.3 MB/s (710–1082)** | 1006.3 MB/s (551–1183) | -11.7% | **1186.1 MB/s (1016–1277)** | 1318.6 MB/s (1194–1403) | -10.1% | 1.66 / 1.51 ms |
| `ss-chacha20` | **561.8 MB/s (547–677)** | 620.3 MB/s (541–759) | -9.4% | **861.3 MB/s (817–950)** | 898.4 MB/s (866–982) | -4.1% | 1.45 / 1.61 ms |
| `ss-2022` | **1176.7 MB/s (873–1271)** | 1031.9 MB/s (840–1177) | +14.0% | **1442.5 MB/s (1331–1603)** | 1344.9 MB/s (1279–1412) | +7.3% | 1.52 / 11.53 ms |
| `vless-plain` | **1198.1 MB/s (952–1901)** | 428.1 MB/s (403–1671) | +179.8% | **2217.5 MB/s (1693–2340)** | 2040.2 MB/s (1627–2203) | +8.7% | 6.65 / 1.53 ms |
| `vless-tls-vision` | **754.2 MB/s (698–1086)** | 738.9 MB/s (704–914) | +2.1% | **1252.9 MB/s (1160–1298)** | 1337.5 MB/s (1215–1381) | -6.3% | 5.42 / 4.19 ms |
| `trojan-tls` | **382.7 MB/s (331–615)** | 594.2 MB/s (329–852) | -35.6% | **1178.8 MB/s (723–1346)** | 1353.8 MB/s (1043–1478) | -12.9% | 5.46 / 3.76 ms |
| `hysteria2` | **210.7 MB/s (187–229)** | 220.1 MB/s (192–234) | -4.3% | **212.7 MB/s (189–216)** | 217.8 MB/s (204–220) | -2.3% | 11.25 / 1.84 ms |
| `snell-v6` | **331.4 MB/s (289–360)** | 334.1 MB/s (262–567) | -0.8% | **1431.7 MB/s (1071–1452)** | 1027.7 MB/s (877–1214) | +39.3% | 1.67 / 11.36 ms |

### 6. Windows Client Speed Comparison (`honk.exe` vs `sing-box.exe` client, `shared sing-box backend`)

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **541.9 MB/s (537–641)** | 340.9 MB/s (266–490) | +59.0% | **817.3 MB/s (763–839)** | 735.7 MB/s (690–762) | +11.1% | 1.72 / 2.13 ms |
| `ss-chacha20` | **601.2 MB/s (420–636)** | 280.5 MB/s (276–371) | +114.3% | **656.5 MB/s (636–691)** | 593.1 MB/s (570–610) | +10.7% | 1.75 / 13.84 ms |
| `ss-2022` | **762.2 MB/s (673–1239)** | 475.3 MB/s (286–603) | +60.4% | **1328.6 MB/s (1172–1387)** | 1344.1 MB/s (1178–1434) | -1.2% | 1.83 / 15.58 ms |
| `vless-plain` | **1121.8 MB/s (800–1289)** | 633.2 MB/s (565–798) | +77.2% | **2040.2 MB/s (1740–2322)** | 1660.8 MB/s (1479–2179) | +22.8% | 1.78 / 14.91 ms |
| `vless-tls-vision` | **625.2 MB/s (352–752)** | 415.4 MB/s (401–571) | +50.5% | **841.0 MB/s (772–860)** | 818.6 MB/s (765–841) | +2.7% | 4.25 / 2.96 ms |
| `trojan-tls` | **587.7 MB/s (511–764)** | 469.6 MB/s (272–513) | +25.1% | **949.0 MB/s (868–959)** | 827.0 MB/s (726–854) | +14.8% | 4.22 / 15.09 ms |
| `hysteria2` | **108.8 MB/s (102–117)** | 95.9 MB/s (81–100) | +13.5% | **80.3 MB/s (78–81)** | 139.8 MB/s (138–143) | -42.6% | 1.77 / 13.46 ms |
| `snell-v6` | **826.9 MB/s (723–909)** | 413.4 MB/s (339–433) | +100.0% | **1120.9 MB/s (1064–1263)** | 626.3 MB/s (603–672) | +79.0% | 11.97 / 12.83 ms |

### 7. Client Latency Breakdown (`shared sing-box backend`, sequential p50)

`connect` = SOCKS5 CONNECT to reply; `total` = SOCKS5 request end-to-end latency.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) |
| :--- | ---: | ---: |
| `ss-aes256` | 0.64 / 0.91 ms | 1.72 / 2.13 ms |
| `ss-chacha20` | 0.65 / 12.56 ms | 1.75 / 13.84 ms |
| `ss-2022` | 0.73 / 14.56 ms | 1.83 / 15.58 ms |
| `vless-plain` | 0.65 / 13.81 ms | 1.78 / 14.91 ms |
| `vless-tls-vision` | 3.24 / 1.80 ms | 4.25 / 2.96 ms |
| `trojan-tls` | 3.22 / 13.89 ms | 4.22 / 15.09 ms |
| `hysteria2` | 0.43 / 11.97 ms | 1.77 / 13.46 ms |
| `snell-v6` | 10.66 / 11.29 ms | 11.97 / 12.83 ms |

### 8. Windows Client Speed Comparison (`honk.exe` vs `concord.exe` client, `shared sing-box backend`)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `cc`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **541.9 MB/s (537–641)** | 448.5 MB/s (178–863) | +20.8% | **817.3 MB/s (763–839)** | 866.5 MB/s (784–886) | -5.7% | 1.72 / 1.80 ms |
| `ss-chacha20` | **601.2 MB/s (420–636)** | 471.8 MB/s (353–628) | +27.4% | **656.5 MB/s (636–691)** | 668.5 MB/s (639–706) | -1.8% | 1.75 / 1.72 ms |
| `ss-2022` | **762.2 MB/s (673–1239)** | 742.2 MB/s (533–1261) | +2.7% | **1328.6 MB/s (1172–1387)** | 1375.1 MB/s (1191–1429) | -3.4% | 1.83 / 1.91 ms |
| `vless-plain` | **1121.8 MB/s (800–1289)** | 1398.2 MB/s (711–1809) | -19.8% | **2040.2 MB/s (1740–2322)** | 2043.8 MB/s (1789–2130) | -0.2% | 1.78 / 1.77 ms |
| `vless-tls-vision` | **625.2 MB/s (352–752)** | 401.3 MB/s (346–802) | +55.8% | **841.0 MB/s (772–860)** | 793.3 MB/s (788–871) | +6.0% | 4.25 / 2.78 ms |
| `trojan-tls` | **587.7 MB/s (511–764)** | 511.2 MB/s (448–657) | +14.9% | **949.0 MB/s (868–959)** | 903.9 MB/s (839–926) | +5.0% | 4.22 / 2.80 ms |
| `hysteria2` | **108.8 MB/s (102–117)** | 95.5 MB/s (87–97) | +14.0% | **80.3 MB/s (78–81)** | 75.4 MB/s (70–81) | +6.4% | 1.77 / 13.10 ms |
| `snell-v6` | **826.9 MB/s (723–909)** | 515.9 MB/s (406–574) | +60.3% | **1120.9 MB/s (1064–1263)** | 1100.3 MB/s (925–1143) | +1.9% | 11.97 / 2.09 ms |
