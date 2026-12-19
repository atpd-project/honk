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
| `ss-aes256` | **5324.6 MB/s (5058–5592)** | 598.8 MB/s (561–621) | +789.2% | **6002.0 MB/s (5609–6310)** | 1052.6 MB/s (981–1102) | +470.2% | 3.23 / 5.39 ms |
| `ss-chacha20` | **5465.6 MB/s (4491–5561)** | 543.9 MB/s (516–568) | +905.0% | **5930.3 MB/s (5637–6003)** | 931.3 MB/s (843–942) | +536.8% | 3.00 / 3.82 ms |
| `ss-2022` | **5430.9 MB/s (4512–5610)** | 1104.0 MB/s (1088–1160) | +391.9% | **6100.5 MB/s (5352–6112)** | 1671.3 MB/s (1632–1837) | +265.0% | 2.83 / 3.68 ms |
| `ss-2022-multi` | **5296.1 MB/s (4442–5310)** | 1255.4 MB/s (1097–1283) | +321.9% | **6274.8 MB/s (6112–6490)** | 1693.1 MB/s (1665–1836) | +270.6% | 2.79 / 5.04 ms |
| `vless-plain` | **5484.4 MB/s (4634–5585)** | 2615.8 MB/s (2485–2773) | +109.7% | **5991.3 MB/s (5692–6519)** | 1500.5 MB/s (1229–1623) | +299.3% | 3.26 / 4.00 ms |
| `vless-tls-vision` | **4812.3 MB/s (4189–5070)** | 730.3 MB/s (714–844) | +559.0% | **6027.8 MB/s (5361–6446)** | 1092.4 MB/s (984–1116) | +451.8% | 3.14 / 8.82 ms |
| `vless-reality-vision` | **4470.6 MB/s (4227–4905)** | 704.5 MB/s (659–733) | +534.6% | **6106.2 MB/s (5995–6367)** | 1068.0 MB/s (1041–1120) | +471.7% | 2.92 / 29.13 ms |
| `trojan-tls` | **4547.7 MB/s (4414–5621)** | 782.5 MB/s (716–819) | +481.2% | **6455.6 MB/s (6353–6640)** | 1175.3 MB/s (1143–1245) | +449.3% | 3.13 / 9.84 ms |
| `hysteria2` | **5237.6 MB/s (5176–5521)** | 391.9 MB/s (368–428) | +1236.4% | **6202.9 MB/s (6136–6306)** | 384.6 MB/s (373–414) | +1512.6% | 3.06 / 4.07 ms |
| `snell-v6` | **4718.2 MB/s (4510–4766)** | 476.8 MB/s (437–489) | +889.6% | **5172.8 MB/s (4992–5387)** | 952.3 MB/s (899–990) | +443.2% | 3.46 / 4.69 ms |
| `vmess` | **5087.1 MB/s (4140–5637)** | 616.5 MB/s (591–632) | +725.2% | **6058.2 MB/s (5727–6349)** | 1123.4 MB/s (1017–1206) | +439.3% | 2.61 / 6.65 ms |
| `anytls` | **4556.6 MB/s (4360–4780)** | 871.0 MB/s (768–1086) | +423.1% | **6186.9 MB/s (6060–6405)** | 1330.4 MB/s (1240–1394) | +365.0% | 3.45 / 7.05 ms |
| `tuic` | **5389.9 MB/s (4934–5635)** | 405.6 MB/s (391–413) | +1229.0% | **6070.6 MB/s (5783–6174)** | 383.8 MB/s (377–391) | +1481.6% | 2.50 / 3.99 ms |
| `naive` | **5328.0 MB/s (4211–5340)** | 453.9 MB/s (421–459) | +1073.8% | **6005.3 MB/s (5291–6344)** | 546.7 MB/s (531–562) | +998.5% | 3.12 / 5.97 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 5324.6 MB/s (5058–5592) | 5302.5 MB/s (4854–5547) | +0.4% | 6002.0 MB/s (5609–6310) | 6344.4 MB/s (6119–6492) | -5.4% |
| `ss-chacha20` | 5465.6 MB/s (4491–5561) | 4953.4 MB/s (4832–5367) | +10.3% | 5930.3 MB/s (5637–6003) | 5737.9 MB/s (5138–6335) | +3.4% |
| `ss-2022` | 5430.9 MB/s (4512–5610) | 4576.9 MB/s (4088–5134) | +18.7% | 6100.5 MB/s (5352–6112) | 2534.1 MB/s (2009–2762) | +140.7% |
| `ss-2022-multi` | 5296.1 MB/s (4442–5310) | - | - | 6274.8 MB/s (6112–6490) | - | - |
| `vless-plain` | 5484.4 MB/s (4634–5585) | 905.3 MB/s (738–970) | +505.8% | 5991.3 MB/s (5692–6519) | 1994.5 MB/s (1783–2192) | +200.4% |
| `vless-tls-vision` | 4812.3 MB/s (4189–5070) | 652.1 MB/s (547–925) | +637.9% | 6027.8 MB/s (5361–6446) | 2005.5 MB/s (1827–2302) | +200.6% |
| `vless-reality-vision` | 4470.6 MB/s (4227–4905) | 687.6 MB/s (565–911) | +550.2% | 6106.2 MB/s (5995–6367) | 2004.4 MB/s (1783–2393) | +204.6% |
| `trojan-tls` | 4547.7 MB/s (4414–5621) | 786.3 MB/s (602–842) | +478.3% | 6455.6 MB/s (6353–6640) | 1859.0 MB/s (1754–1984) | +247.3% |
| `hysteria2` | 5237.6 MB/s (5176–5521) | 886.7 MB/s (742–914) | +490.7% | 6202.9 MB/s (6136–6306) | 1980.2 MB/s (1859–2128) | +213.2% |
| `snell-v6` | 4718.2 MB/s (4510–4766) | 821.1 MB/s (584–828) | +474.7% | 5172.8 MB/s (4992–5387) | 2015.8 MB/s (1826–2329) | +156.6% |
| `vmess` | 5087.1 MB/s (4140–5637) | - | - | 6058.2 MB/s (5727–6349) | - | - |
| `anytls` | 4556.6 MB/s (4360–4780) | - | - | 6186.9 MB/s (6060–6405) | - | - |
| `tuic` | 5389.9 MB/s (4934–5635) | - | - | 6070.6 MB/s (5783–6174) | - | - |
| `naive` | 5328.0 MB/s (4211–5340) | - | - | 6005.3 MB/s (5291–6344) | - | - |

### 4. Client Swap (`honk` client → `honk` server vs `concord` client → `honk` server)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `concord`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 5324.6 MB/s (5058–5592) | 1122.7 MB/s (1119–1129) | +374.3% | 6002.0 MB/s (5609–6310) | 2175.5 MB/s (2097–2197) | +175.9% | 3.23 / 3.16 ms |
| `ss-chacha20` | 5465.6 MB/s (4491–5561) | 907.8 MB/s (874–973) | +502.1% | 5930.3 MB/s (5637–6003) | 1389.0 MB/s (1358–1411) | +326.9% | 3.00 / 3.08 ms |
| `ss-2022` | 5430.9 MB/s (4512–5610) | 1782.4 MB/s (1013–1928) | +204.7% | 6100.5 MB/s (5352–6112) | 2517.0 MB/s (2381–2573) | +142.4% | 2.83 / 3.36 ms |
| `ss-2022-multi` | 5296.1 MB/s (4442–5310) | 1652.2 MB/s (1457–1940) | +220.5% | 6274.8 MB/s (6112–6490) | 2620.5 MB/s (2509–2643) | +139.5% | 2.79 / 3.68 ms |
| `vless-plain` | 5484.4 MB/s (4634–5585) | 2083.4 MB/s (1971–2131) | +163.2% | 5991.3 MB/s (5692–6519) | 3476.1 MB/s (3328–3513) | +72.4% | 3.26 / 3.58 ms |
| `vless-tls-vision` | 4812.3 MB/s (4189–5070) | 1299.9 MB/s (1200–1331) | +270.2% | 6027.8 MB/s (5361–6446) | 2123.5 MB/s (2069–2212) | +183.9% | 3.14 / 5.87 ms |
| `vless-reality-vision` | 4470.6 MB/s (4227–4905) | - | - | 6106.2 MB/s (5995–6367) | - | - | 2.92 / - ms |
| `trojan-tls` | 4547.7 MB/s (4414–5621) | 1712.8 MB/s (1663–1731) | +165.5% | 6455.6 MB/s (6353–6640) | 2405.0 MB/s (2270–2513) | +168.4% | 3.13 / 5.90 ms |
| `hysteria2` | 5237.6 MB/s (5176–5521) | 558.8 MB/s (489–579) | +837.4% | 6202.9 MB/s (6136–6306) | 544.3 MB/s (524–564) | +1039.6% | 3.06 / 3.26 ms |
| `snell-v6` | 4718.2 MB/s (4510–4766) | 1417.3 MB/s (1334–1517) | +232.9% | 5172.8 MB/s (4992–5387) | 2005.2 MB/s (1840–2142) | +158.0% | 3.46 / 4.20 ms |
| `vmess` | 5087.1 MB/s (4140–5637) | - | - | 6058.2 MB/s (5727–6349) | - | - | 2.61 / - ms |
| `anytls` | 4556.6 MB/s (4360–4780) | - | - | 6186.9 MB/s (6060–6405) | - | - | 3.45 / - ms |
| `tuic` | 5389.9 MB/s (4934–5635) | - | - | 6070.6 MB/s (5783–6174) | - | - | 2.50 / - ms |
| `naive` | 5328.0 MB/s (4211–5340) | - | - | 6005.3 MB/s (5291–6344) | - | - | 3.12 / - ms |

### 5. Client Swap (`honk` client → `honk` server vs `sing-box` client → `honk` server)

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sing-box`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 5324.6 MB/s (5058–5592) | 707.8 MB/s (676–750) | +652.3% | 6002.0 MB/s (5609–6310) | 1365.3 MB/s (1324–1518) | +339.6% | 3.23 / 3.55 ms |
| `ss-chacha20` | 5465.6 MB/s (4491–5561) | 618.7 MB/s (572–687) | +783.4% | 5930.3 MB/s (5637–6003) | 1126.4 MB/s (1063–1247) | +426.5% | 3.00 / 3.62 ms |
| `ss-2022` | 5430.9 MB/s (4512–5610) | 1145.1 MB/s (1104–1306) | +374.3% | 6100.5 MB/s (5352–6112) | 2153.2 MB/s (1992–2222) | +183.3% | 2.83 / 4.47 ms |
| `ss-2022-multi` | 5296.1 MB/s (4442–5310) | 1279.3 MB/s (1228–1360) | +314.0% | 6274.8 MB/s (6112–6490) | 2061.4 MB/s (1846–2155) | +204.4% | 2.79 / 3.76 ms |
| `vless-plain` | 5484.4 MB/s (4634–5585) | 4219.8 MB/s (4088–4599) | +30.0% | 5991.3 MB/s (5692–6519) | 4113.6 MB/s (3739–4246) | +45.6% | 3.26 / 3.71 ms |
| `vless-tls-vision` | 4812.3 MB/s (4189–5070) | 781.0 MB/s (710–835) | +516.2% | 6027.8 MB/s (5361–6446) | 1546.1 MB/s (1471–1621) | +289.9% | 3.14 / 10.52 ms |
| `vless-reality-vision` | 4470.6 MB/s (4227–4905) | - | - | 6106.2 MB/s (5995–6367) | - | - | 2.92 / - ms |
| `trojan-tls` | 4547.7 MB/s (4414–5621) | 794.6 MB/s (727–799) | +472.3% | 6455.6 MB/s (6353–6640) | 1568.2 MB/s (1474–1650) | +311.7% | 3.13 / 12.32 ms |
| `hysteria2` | 5237.6 MB/s (5176–5521) | 412.7 MB/s (362–421) | +1169.1% | 6202.9 MB/s (6136–6306) | 378.6 MB/s (369–379) | +1538.4% | 3.06 / 3.83 ms |
| `snell-v6` | 4718.2 MB/s (4510–4766) | 582.2 MB/s (570–606) | +710.4% | 5172.8 MB/s (4992–5387) | 1247.0 MB/s (1197–1327) | +314.8% | 3.46 / 6.30 ms |
| `vmess` | 5087.1 MB/s (4140–5637) | 643.1 MB/s (578–661) | +691.0% | 6058.2 MB/s (5727–6349) | 1318.2 MB/s (1218–1396) | +359.6% | 2.61 / 5.68 ms |
| `anytls` | 4556.6 MB/s (4360–4780) | 808.7 MB/s (800–856) | +463.4% | 6186.9 MB/s (6060–6405) | 1418.7 MB/s (1326–1457) | +336.1% | 3.45 / 5.59 ms |
| `tuic` | 5389.9 MB/s (4934–5635) | 327.8 MB/s (323–331) | +1544.4% | 6070.6 MB/s (5783–6174) | 338.1 MB/s (329–346) | +1695.5% | 2.50 / 3.83 ms |
| `naive` | 5328.0 MB/s (4211–5340) | - | - | 6005.3 MB/s (5291–6344) | - | - | 3.12 / - ms |
