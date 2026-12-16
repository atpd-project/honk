## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `15.53 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`) | **concord.exe**: `43.17 MiB`
- **Runner**: `AMD EPYC 9V45 96-Core Processor` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `fast`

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
| `ss-aes256` | **1777.1 MB/s (937–2238)** | 515.2 MB/s (387–654) | +244.9% | **2764.8 MB/s (2728–2866)** | 837.1 MB/s (765–847) | +230.3% | 0.80 / 1.23 ms |
| `ss-chacha20` | **970.0 MB/s (747–1294)** | 527.9 MB/s (379–633) | +83.7% | **1694.2 MB/s (1645–2011)** | 721.0 MB/s (679–821) | +135.0% | 0.84 / 1.16 ms |
| `ss-2022` | **1485.3 MB/s (1024–3263)** | 421.8 MB/s (268–970) | +252.1% | **3510.2 MB/s (3250–3685)** | 1360.3 MB/s (1249–1651) | +158.0% | 0.80 / 1.23 ms |
| `vless-plain` | **1715.8 MB/s (519–1774)** | 326.2 MB/s (250–953) | +426.1% | **3986.3 MB/s (3772–4830)** | 2226.9 MB/s (941–3020) | +79.0% | 0.80 / 1.15 ms |
| `vless-tls-vision` | **1946.1 MB/s (1158–2077)** | 777.5 MB/s (515–795) | +150.3% | **2427.9 MB/s (2221–2743)** | 945.0 MB/s (925–1000) | +156.9% | 3.28 / 1.94 ms |
| `trojan-tls` | **671.1 MB/s (428–711)** | 512.8 MB/s (410–780) | +30.9% | **2179.9 MB/s (1545–3143)** | 982.6 MB/s (931–1219) | +121.9% | 3.49 / 1.72 ms |
| `hysteria2` | **393.1 MB/s (363–458)** | 50.6 MB/s (46–89) | +676.8% | **392.5 MB/s (354–407)** | 195.4 MB/s (188–200) | +100.9% | 0.98 / 1.13 ms |
| `snell-v6` | **597.7 MB/s (417–2161)** | 552.1 MB/s (454–625) | +8.3% | **2275.8 MB/s (1351–2852)** | 755.4 MB/s (717–886) | +201.3% | 0.88 / 1.54 ms |

### 3. Windows Client Speed Comparison (`honk.exe` vs `sing-box.exe` client, `shared honk.exe backend`)

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **1777.1 MB/s (937–2238)** | 686.6 MB/s (599–835) | +158.8% | **2764.8 MB/s (2728–2866)** | 1271.4 MB/s (1030–1328) | +117.5% | 0.80 / 1.25 ms |
| `ss-chacha20` | **970.0 MB/s (747–1294)** | 503.4 MB/s (433–646) | +92.7% | **1694.2 MB/s (1645–2011)** | 972.1 MB/s (940–1044) | +74.3% | 0.84 / 1.17 ms |
| `ss-2022` | **1485.3 MB/s (1024–3263)** | 1027.7 MB/s (607–1703) | +44.5% | **3510.2 MB/s (3250–3685)** | 1891.4 MB/s (1590–2176) | +85.6% | 0.80 / 0.99 ms |
| `vless-plain` | **1715.8 MB/s (519–1774)** | 1161.1 MB/s (506–2021) | +47.8% | **3986.3 MB/s (3772–4830)** | 3753.7 MB/s (1938–3902) | +6.2% | 0.80 / 0.99 ms |
| `vless-tls-vision` | **1946.1 MB/s (1158–2077)** | 661.6 MB/s (379–859) | +194.2% | **2427.9 MB/s (2221–2743)** | 1042.0 MB/s (945–1149) | +133.0% | 3.28 / 2.72 ms |
| `trojan-tls` | **671.1 MB/s (428–711)** | 399.9 MB/s (328–427) | +67.8% | **2179.9 MB/s (1545–3143)** | 891.0 MB/s (796–995) | +144.7% | 3.49 / 2.69 ms |
| `hysteria2` | **393.1 MB/s (363–458)** | 359.4 MB/s (332–385) | +9.4% | **392.5 MB/s (354–407)** | 381.1 MB/s (352–402) | +3.0% | 0.98 / 0.95 ms |
| `snell-v6` | **597.7 MB/s (417–2161)** | 462.1 MB/s (422–477) | +29.3% | **2275.8 MB/s (1351–2852)** | 897.5 MB/s (808–921) | +153.6% | 0.88 / 1.32 ms |

### 4. Client Latency Breakdown (`shared honk.exe backend`, sequential p50)

`connect` = SOCKS5 CONNECT to reply; `total` = SOCKS5 request end-to-end latency.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) |
| :--- | ---: | ---: |
| `ss-aes256` | 0.34 / 0.56 ms | 0.80 / 1.25 ms |
| `ss-chacha20` | 0.37 / 0.50 ms | 0.84 / 1.17 ms |
| `ss-2022` | 0.34 / 0.46 ms | 0.80 / 0.99 ms |
| `vless-plain` | 0.33 / 0.44 ms | 0.80 / 0.99 ms |
| `vless-tls-vision` | 2.73 / 1.94 ms | 3.28 / 2.72 ms |
| `trojan-tls` | 2.86 / 1.99 ms | 3.49 / 2.69 ms |
| `hysteria2` | 0.28 / 0.29 ms | 0.98 / 0.95 ms |
| `snell-v6` | 0.35 / 0.50 ms | 0.88 / 1.32 ms |

### 5. Windows Client Speed Comparison (`honk.exe` vs `concord.exe` client, `shared honk.exe backend`)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `cc`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **1777.1 MB/s (937–2238)** | 969.3 MB/s (685–1290) | +83.3% | **2764.8 MB/s (2728–2866)** | 1988.5 MB/s (1419–2007) | +39.0% | 0.80 / 1.04 ms |
| `ss-chacha20` | **970.0 MB/s (747–1294)** | 849.5 MB/s (569–1103) | +14.2% | **1694.2 MB/s (1645–2011)** | 1535.4 MB/s (1178–1708) | +10.3% | 0.84 / 1.85 ms |
| `ss-2022` | **1485.3 MB/s (1024–3263)** | 767.1 MB/s (693–1023) | +93.6% | **3510.2 MB/s (3250–3685)** | 2861.7 MB/s (2339–2893) | +22.7% | 0.80 / 0.85 ms |
| `vless-plain` | **1715.8 MB/s (519–1774)** | 2657.7 MB/s (1146–3251) | -35.4% | **3986.3 MB/s (3772–4830)** | 3293.7 MB/s (2350–4101) | +21.0% | 0.80 / 0.85 ms |
| `vless-tls-vision` | **1946.1 MB/s (1158–2077)** | 1037.5 MB/s (864–1487) | +87.6% | **2427.9 MB/s (2221–2743)** | 2172.0 MB/s (2065–2317) | +11.8% | 3.28 / 7.60 ms |
| `trojan-tls` | **671.1 MB/s (428–711)** | 686.0 MB/s (517–1321) | -2.2% | **2179.9 MB/s (1545–3143)** | 2476.2 MB/s (1886–2614) | -12.0% | 3.49 / 2.28 ms |
| `hysteria2` | **393.1 MB/s (363–458)** | 371.9 MB/s (337–432) | +5.7% | **392.5 MB/s (354–407)** | 363.5 MB/s (343–382) | +8.0% | 0.98 / 0.90 ms |
| `snell-v6` | **597.7 MB/s (417–2161)** | 523.6 MB/s (320–1139) | +14.1% | **2275.8 MB/s (1351–2852)** | 1663.1 MB/s (1541–2368) | +36.8% | 0.88 / 0.88 ms |

### 6. Windows Client Speed Comparison (`honk.exe` vs `sing-box.exe` client, `shared sing-box backend`)

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **896.1 MB/s (507–1033)** | 515.2 MB/s (387–654) | +73.9% | **1306.7 MB/s (1212–1317)** | 837.1 MB/s (765–847) | +56.1% | 1.00 / 1.23 ms |
| `ss-chacha20` | **813.9 MB/s (651–1093)** | 527.9 MB/s (379–633) | +54.2% | **1213.9 MB/s (1135–1264)** | 721.0 MB/s (679–821) | +68.4% | 0.96 / 1.16 ms |
| `ss-2022` | **1895.2 MB/s (833–2019)** | 421.8 MB/s (268–970) | +349.3% | **2303.8 MB/s (2229–2420)** | 1360.3 MB/s (1249–1651) | +69.4% | 10.70 / 1.23 ms |
| `vless-plain` | **2279.5 MB/s (1486–2938)** | 326.2 MB/s (250–953) | +598.9% | **3686.7 MB/s (2926–4418)** | 2226.9 MB/s (941–3020) | +65.6% | 1.05 / 1.15 ms |
| `vless-tls-vision` | **825.5 MB/s (560–896)** | 777.5 MB/s (515–795) | +6.2% | **1424.0 MB/s (1415–1481)** | 945.0 MB/s (925–1000) | +50.7% | 2.90 / 1.94 ms |
| `trojan-tls` | **905.8 MB/s (863–983)** | 512.8 MB/s (410–780) | +76.6% | **1531.5 MB/s (1327–1543)** | 982.6 MB/s (931–1219) | +55.9% | 2.86 / 1.72 ms |
| `hysteria2` | **44.9 MB/s (38–48)** | 50.6 MB/s (46–89) | -11.3% | **79.6 MB/s (74–83)** | 195.4 MB/s (188–200) | -59.2% | 6.05 / 1.13 ms |
| `snell-v6` | **843.2 MB/s (610–1144)** | 552.1 MB/s (454–625) | +52.7% | **1600.1 MB/s (1345–1806)** | 755.4 MB/s (717–886) | +111.8% | 6.53 / 1.54 ms |

### 7. Client Latency Breakdown (`shared sing-box backend`, sequential p50)

`connect` = SOCKS5 CONNECT to reply; `total` = SOCKS5 request end-to-end latency.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) |
| :--- | ---: | ---: |
| `ss-aes256` | 0.36 / 0.49 ms | 1.00 / 1.23 ms |
| `ss-chacha20` | 0.35 / 0.47 ms | 0.96 / 1.16 ms |
| `ss-2022` | 10.04 / 0.53 ms | 10.70 / 1.23 ms |
| `vless-plain` | 0.41 / 0.50 ms | 1.05 / 1.15 ms |
| `vless-tls-vision` | 2.16 / 1.12 ms | 2.90 / 1.94 ms |
| `trojan-tls` | 2.15 / 1.06 ms | 2.86 / 1.72 ms |
| `hysteria2` | 5.14 / 0.31 ms | 6.05 / 1.13 ms |
| `snell-v6` | 5.42 / 0.51 ms | 6.53 / 1.54 ms |

### 8. Windows Client Speed Comparison (`honk.exe` vs `concord.exe` client, `shared sing-box backend`)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `cc`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **896.1 MB/s (507–1033)** | 1005.2 MB/s (641–1191) | -10.9% | **1306.7 MB/s (1212–1317)** | 964.3 MB/s (916–1099) | +35.5% | 1.00 / 1.19 ms |
| `ss-chacha20` | **813.9 MB/s (651–1093)** | 665.0 MB/s (518–804) | +22.4% | **1213.9 MB/s (1135–1264)** | 876.6 MB/s (802–1160) | +38.5% | 0.96 / 14.75 ms |
| `ss-2022` | **1895.2 MB/s (833–2019)** | 908.8 MB/s (456–1300) | +108.5% | **2303.8 MB/s (2229–2420)** | 1725.5 MB/s (1496–1782) | +33.5% | 10.70 / 14.98 ms |
| `vless-plain` | **2279.5 MB/s (1486–2938)** | 1006.1 MB/s (842–2736) | +126.6% | **3686.7 MB/s (2926–4418)** | 3271.0 MB/s (2782–3280) | +12.7% | 1.05 / 1.07 ms |
| `vless-tls-vision` | **825.5 MB/s (560–896)** | 624.9 MB/s (551–846) | +32.1% | **1424.0 MB/s (1415–1481)** | 1071.8 MB/s (1005–1111) | +32.9% | 2.90 / 1.96 ms |
| `trojan-tls` | **905.8 MB/s (863–983)** | 654.3 MB/s (509–1014) | +38.4% | **1531.5 MB/s (1327–1543)** | 1092.8 MB/s (1003–1114) | +40.1% | 2.86 / 1.76 ms |
| `hysteria2` | **44.9 MB/s (38–48)** | 39.1 MB/s (38–43) | +14.8% | **79.6 MB/s (74–83)** | 54.8 MB/s (51–62) | +45.4% | 6.05 / 1.03 ms |
| `snell-v6` | **843.2 MB/s (610–1144)** | 813.9 MB/s (564–1091) | +3.6% | **1600.1 MB/s (1345–1806)** | 1729.6 MB/s (1423–1812) | -7.5% | 6.53 / 1.37 ms |
