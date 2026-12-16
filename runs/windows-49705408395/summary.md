## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `15.52 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`) | **concord.exe**: `43.17 MiB`
- **Runner**: `INTEL(R) XEON(R) PLATINUM 8573C` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `mid`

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
| `ss-aes256` | **1127.6 MB/s (827–1166)** | 320.9 MB/s (233–457) | +251.4% | **1311.7 MB/s (1168–1447)** | 722.3 MB/s (700–767) | +81.6% | 6.76 / 15.09 ms |
| `ss-chacha20` | **713.1 MB/s (382–734)** | 284.1 MB/s (218–307) | +151.0% | **812.9 MB/s (795–868)** | 605.4 MB/s (577–622) | +34.3% | 1.41 / 13.30 ms |
| `ss-2022` | **981.6 MB/s (874–1120)** | 460.9 MB/s (393–830) | +113.0% | **1555.4 MB/s (1380–1815)** | 1192.6 MB/s (1076–1360) | +30.4% | 11.78 / 2.37 ms |
| `vless-plain` | **1260.2 MB/s (1009–2100)** | 887.6 MB/s (507–1091) | +42.0% | **1992.6 MB/s (1409–2226)** | 2033.3 MB/s (1872–2054) | -2.0% | 1.54 / 13.95 ms |
| `vless-tls-vision` | **924.6 MB/s (806–994)** | 449.7 MB/s (277–593) | +105.6% | **1274.7 MB/s (911–1382)** | 729.1 MB/s (678–784) | +74.8% | 15.68 / 14.97 ms |
| `trojan-tls` | **351.3 MB/s (250–656)** | 429.0 MB/s (356–488) | -18.1% | **1537.3 MB/s (1253–1702)** | 824.0 MB/s (770–845) | +86.6% | 5.42 / 13.70 ms |
| `hysteria2` | **229.8 MB/s (179–262)** | 102.5 MB/s (94–106) | +124.2% | **211.4 MB/s (194–222)** | 140.6 MB/s (139–141) | +50.3% | 11.04 / 13.52 ms |
| `snell-v6` | **414.6 MB/s (331–491)** | 361.6 MB/s (308–382) | +14.6% | **1193.9 MB/s (1177–1353)** | 617.3 MB/s (594–680) | +93.4% | 1.98 / 15.09 ms |

### 3. Windows Client Speed Comparison (`honk.exe` vs `sing-box.exe` client, `shared honk.exe backend`)

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **1127.6 MB/s (827–1166)** | 480.9 MB/s (315–531) | +134.5% | **1311.7 MB/s (1168–1447)** | 812.0 MB/s (774–832) | +61.5% | 6.76 / 11.95 ms |
| `ss-chacha20` | **713.1 MB/s (382–734)** | 412.8 MB/s (356–482) | +72.8% | **812.9 MB/s (795–868)** | 639.2 MB/s (589–651) | +27.2% | 1.41 / 11.89 ms |
| `ss-2022` | **981.6 MB/s (874–1120)** | 656.5 MB/s (496–734) | +49.5% | **1555.4 MB/s (1380–1815)** | 1274.5 MB/s (1235–1404) | +22.0% | 11.78 / 11.86 ms |
| `vless-plain` | **1260.2 MB/s (1009–2100)** | 513.1 MB/s (306–973) | +145.6% | **1992.6 MB/s (1409–2226)** | 1877.5 MB/s (1568–2039) | +6.1% | 1.54 / 11.92 ms |
| `vless-tls-vision` | **924.6 MB/s (806–994)** | 533.0 MB/s (417–557) | +73.5% | **1274.7 MB/s (911–1382)** | 820.8 MB/s (755–827) | +55.3% | 15.68 / 13.92 ms |
| `trojan-tls` | **351.3 MB/s (250–656)** | 220.9 MB/s (205–329) | +59.0% | **1537.3 MB/s (1253–1702)** | 778.0 MB/s (758–813) | +97.6% | 5.42 / 13.56 ms |
| `hysteria2` | **229.8 MB/s (179–262)** | 210.5 MB/s (200–223) | +9.2% | **211.4 MB/s (194–222)** | 236.9 MB/s (229–244) | -10.8% | 11.04 / 11.65 ms |
| `snell-v6` | **414.6 MB/s (331–491)** | 214.1 MB/s (177–358) | +93.6% | **1193.9 MB/s (1177–1353)** | 670.3 MB/s (647–702) | +78.1% | 1.98 / 11.80 ms |

### 4. Client Latency Breakdown (`shared honk.exe backend`, sequential p50)

`connect` = SOCKS5 CONNECT to reply; `total` = SOCKS5 request end-to-end latency.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) |
| :--- | ---: | ---: |
| `ss-aes256` | 5.70 / 10.92 ms | 6.76 / 11.95 ms |
| `ss-chacha20` | 0.57 / 10.90 ms | 1.41 / 11.89 ms |
| `ss-2022` | 10.90 / 10.94 ms | 11.78 / 11.86 ms |
| `vless-plain` | 0.62 / 10.93 ms | 1.54 / 11.92 ms |
| `vless-tls-vision` | 14.62 / 12.65 ms | 15.68 / 13.92 ms |
| `trojan-tls` | 4.46 / 12.49 ms | 5.42 / 13.56 ms |
| `hysteria2` | 9.99 / 10.39 ms | 11.04 / 11.65 ms |
| `snell-v6` | 0.89 / 10.49 ms | 1.98 / 11.80 ms |

### 5. Windows Client Speed Comparison (`honk.exe` vs `concord.exe` client, `shared honk.exe backend`)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `cc`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **1127.6 MB/s (827–1166)** | 793.4 MB/s (699–1057) | +42.1% | **1311.7 MB/s (1168–1447)** | 1383.0 MB/s (1239–1436) | -5.2% | 6.76 / 11.89 ms |
| `ss-chacha20` | **713.1 MB/s (382–734)** | 656.8 MB/s (561–831) | +8.6% | **812.9 MB/s (795–868)** | 953.3 MB/s (802–1058) | -14.7% | 1.41 / 11.91 ms |
| `ss-2022` | **981.6 MB/s (874–1120)** | 1034.7 MB/s (714–1248) | -5.1% | **1555.4 MB/s (1380–1815)** | 1705.0 MB/s (1466–1819) | -8.8% | 11.78 / 6.42 ms |
| `vless-plain` | **1260.2 MB/s (1009–2100)** | 931.6 MB/s (594–1302) | +35.3% | **1992.6 MB/s (1409–2226)** | 2141.5 MB/s (1117–2216) | -7.0% | 1.54 / 1.51 ms |
| `vless-tls-vision` | **924.6 MB/s (806–994)** | 724.9 MB/s (454–940) | +27.6% | **1274.7 MB/s (911–1382)** | 1353.5 MB/s (1172–1399) | -5.8% | 15.68 / 3.77 ms |
| `trojan-tls` | **351.3 MB/s (250–656)** | 514.3 MB/s (417–649) | -31.7% | **1537.3 MB/s (1253–1702)** | 1442.8 MB/s (1263–1497) | +6.6% | 5.42 / 3.87 ms |
| `hysteria2` | **229.8 MB/s (179–262)** | 213.6 MB/s (182–260) | +7.6% | **211.4 MB/s (194–222)** | 207.3 MB/s (202–215) | +2.0% | 11.04 / 11.32 ms |
| `snell-v6` | **414.6 MB/s (331–491)** | 336.2 MB/s (254–502) | +23.3% | **1193.9 MB/s (1177–1353)** | 1123.8 MB/s (655–1316) | +6.2% | 1.98 / 11.42 ms |

### 6. Windows Client Speed Comparison (`honk.exe` vs `sing-box.exe` client, `shared sing-box backend`)

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **611.8 MB/s (552–751)** | 320.9 MB/s (233–457) | +90.6% | **795.8 MB/s (694–807)** | 722.3 MB/s (700–767) | +10.2% | 1.80 / 15.09 ms |
| `ss-chacha20` | **533.3 MB/s (525–677)** | 284.1 MB/s (218–307) | +87.7% | **638.2 MB/s (622–704)** | 605.4 MB/s (577–622) | +5.4% | 1.80 / 13.30 ms |
| `ss-2022` | **725.4 MB/s (660–921)** | 460.9 MB/s (393–830) | +57.4% | **1326.3 MB/s (1168–1341)** | 1192.6 MB/s (1076–1360) | +11.2% | 1.93 / 2.37 ms |
| `vless-plain` | **2150.6 MB/s (1227–2206)** | 887.6 MB/s (507–1091) | +142.3% | **2015.7 MB/s (1709–2309)** | 2033.3 MB/s (1872–2054) | -0.9% | 11.92 / 13.95 ms |
| `vless-tls-vision` | **575.3 MB/s (490–700)** | 449.7 MB/s (277–593) | +27.9% | **835.1 MB/s (766–858)** | 729.1 MB/s (678–784) | +14.5% | 4.46 / 14.97 ms |
| `trojan-tls` | **572.2 MB/s (538–719)** | 429.0 MB/s (356–488) | +33.4% | **899.3 MB/s (788–944)** | 824.0 MB/s (770–845) | +9.1% | 14.72 / 13.70 ms |
| `hysteria2` | **109.1 MB/s (91–128)** | 102.5 MB/s (94–106) | +6.4% | **80.6 MB/s (79–81)** | 140.6 MB/s (139–141) | -42.7% | 12.00 / 13.52 ms |
| `snell-v6` | **789.2 MB/s (627–829)** | 361.6 MB/s (308–382) | +118.2% | **1207.1 MB/s (1113–1218)** | 617.3 MB/s (594–680) | +95.5% | 2.10 / 15.09 ms |

### 7. Client Latency Breakdown (`shared sing-box backend`, sequential p50)

`connect` = SOCKS5 CONNECT to reply; `total` = SOCKS5 request end-to-end latency.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) |
| :--- | ---: | ---: |
| `ss-aes256` | 0.69 / 13.86 ms | 1.80 / 15.09 ms |
| `ss-chacha20` | 0.66 / 12.10 ms | 1.80 / 13.30 ms |
| `ss-2022` | 0.70 / 0.97 ms | 1.93 / 2.37 ms |
| `vless-plain` | 10.80 / 12.82 ms | 11.92 / 13.95 ms |
| `vless-tls-vision` | 3.37 / 13.84 ms | 4.46 / 14.97 ms |
| `trojan-tls` | 13.50 / 12.46 ms | 14.72 / 13.70 ms |
| `hysteria2` | 10.66 / 12.05 ms | 12.00 / 13.52 ms |
| `snell-v6` | 0.73 / 13.54 ms | 2.10 / 15.09 ms |

### 8. Windows Client Speed Comparison (`honk.exe` vs `concord.exe` client, `shared sing-box backend`)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `cc`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **611.8 MB/s (552–751)** | 794.1 MB/s (573–913) | -23.0% | **795.8 MB/s (694–807)** | 858.9 MB/s (792–895) | -7.4% | 1.80 / 1.85 ms |
| `ss-chacha20` | **533.3 MB/s (525–677)** | 620.4 MB/s (406–653) | -14.0% | **638.2 MB/s (622–704)** | 653.2 MB/s (644–711) | -2.3% | 1.80 / 1.78 ms |
| `ss-2022` | **725.4 MB/s (660–921)** | 675.5 MB/s (552–822) | +7.4% | **1326.3 MB/s (1168–1341)** | 1419.8 MB/s (1262–1457) | -6.6% | 1.93 / 1.82 ms |
| `vless-plain` | **2150.6 MB/s (1227–2206)** | 1186.0 MB/s (417–1574) | +81.3% | **2015.7 MB/s (1709–2309)** | 2050.2 MB/s (1886–2098) | -1.7% | 11.92 / 1.79 ms |
| `vless-tls-vision` | **575.3 MB/s (490–700)** | 523.0 MB/s (382–624) | +10.0% | **835.1 MB/s (766–858)** | 860.1 MB/s (793–885) | -2.9% | 4.46 / 2.85 ms |
| `trojan-tls` | **572.2 MB/s (538–719)** | 686.1 MB/s (462–888) | -16.6% | **899.3 MB/s (788–944)** | 933.0 MB/s (842–959) | -3.6% | 14.72 / 2.76 ms |
| `hysteria2` | **109.1 MB/s (91–128)** | 92.5 MB/s (79–112) | +18.0% | **80.6 MB/s (79–81)** | 72.2 MB/s (71–74) | +11.7% | 12.00 / 13.48 ms |
| `snell-v6` | **789.2 MB/s (627–829)** | 676.5 MB/s (540–743) | +16.7% | **1207.1 MB/s (1113–1218)** | 1106.1 MB/s (1068–1143) | +9.1% | 2.10 / 2.15 ms |
