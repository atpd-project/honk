## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `AMD EPYC 9V45 96-Core Processor` (4 vCPU, 15.6 GiB RAM, Linux/x86_64) | **Tier**: `fast`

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
| `ss-aes256` | **6330.3 MB/s (5596–6624)** | 789.3 MB/s (739–835) | +702.0% | **7834.6 MB/s (5789–7920)** | 1376.9 MB/s (1214–1453) | +469.0% | 2.12 / 3.24 ms |
| `ss-chacha20` | **5715.5 MB/s (5492–6523)** | 692.5 MB/s (651–718) | +725.4% | **7052.6 MB/s (6172–7408)** | 1199.6 MB/s (1149–1259) | +487.9% | 2.06 / 3.34 ms |
| `ss-2022` | **5879.0 MB/s (5832–6059)** | 1570.2 MB/s (1400–1673) | +274.4% | **7824.3 MB/s (6740–8058)** | 2082.4 MB/s (1913–2190) | +275.7% | 2.12 / 3.62 ms |
| `ss-2022-multi` | **5858.1 MB/s (5294–6031)** | 1558.9 MB/s (1398–1564) | +275.8% | **7590.1 MB/s (7268–7796)** | 2059.1 MB/s (1960–2115) | +268.6% | 2.04 / 3.86 ms |
| `vless-plain` | **5640.6 MB/s (5467–5822)** | 3364.9 MB/s (3150–3417) | +67.6% | **8061.6 MB/s (7608–8157)** | 3571.0 MB/s (3467–4239) | +125.7% | 2.11 / 3.24 ms |
| `vless-tls-vision` | **6036.1 MB/s (5709–6303)** | 857.5 MB/s (835–997) | +603.9% | **7674.5 MB/s (7165–7974)** | 1451.5 MB/s (1351–1518) | +428.7% | 2.06 / 12.56 ms |
| `vless-reality-vision` | **5794.0 MB/s (5539–5901)** | 884.4 MB/s (872–1025) | +555.2% | **7501.5 MB/s (7241–7887)** | 1382.4 MB/s (1258–1438) | +442.6% | 2.42 / 21.68 ms |
| `trojan-tls` | **6008.6 MB/s (5637–6291)** | 953.8 MB/s (899–1006) | +530.0% | **7651.1 MB/s (6892–8157)** | 1404.4 MB/s (930–1582) | +444.8% | 2.03 / 11.92 ms |
| `hysteria2` | **5789.8 MB/s (5714–6504)** | 439.0 MB/s (327–556) | +1218.9% | **7535.4 MB/s (7423–8093)** | 473.7 MB/s (457–487) | +1490.8% | 2.17 / 3.03 ms |
| `snell-v6` | **5553.5 MB/s (5531–5881)** | 624.6 MB/s (564–671) | +789.1% | **7381.6 MB/s (7308–7849)** | 1138.8 MB/s (1009–1202) | +548.2% | 2.16 / 4.70 ms |
| `vmess` | **5607.6 MB/s (5247–5701)** | 768.7 MB/s (752–799) | +629.5% | **7290.3 MB/s (7028–7486)** | 1345.8 MB/s (1318–1595) | +441.7% | 2.03 / 5.14 ms |
| `anytls` | **5582.8 MB/s (5493–5949)** | 1010.3 MB/s (958–1202) | +452.6% | **7640.1 MB/s (6873–8211)** | 1711.4 MB/s (1500–1868) | +346.4% | 2.14 / 3.51 ms |
| `tuic` | **5850.9 MB/s (5563–6141)** | 518.1 MB/s (502–530) | +1029.3% | **7556.2 MB/s (7003–8511)** | 487.5 MB/s (470–517) | +1450.0% | 1.94 / 2.89 ms |
| `naive` | **5526.6 MB/s (5373–6037)** | 634.6 MB/s (618–644) | +770.8% | **7344.0 MB/s (7140–7595)** | 706.9 MB/s (688–733) | +938.9% | 2.06 / 3.97 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 6330.3 MB/s (5596–6624) | 5761.8 MB/s (5154–6102) | +9.9% | 7834.6 MB/s (5789–7920) | 7042.4 MB/s (6800–7774) | +11.2% |
| `ss-chacha20` | 5715.5 MB/s (5492–6523) | 5984.0 MB/s (5705–6090) | -4.5% | 7052.6 MB/s (6172–7408) | 6427.0 MB/s (5909–7656) | +9.7% |
| `ss-2022` | 5879.0 MB/s (5832–6059) | 6246.1 MB/s (5944–6395) | -5.9% | 7824.3 MB/s (6740–8058) | 2583.1 MB/s (1990–2849) | +202.9% |
| `ss-2022-multi` | 5858.1 MB/s (5294–6031) | - | - | 7590.1 MB/s (7268–7796) | - | - |
| `vless-plain` | 5640.6 MB/s (5467–5822) | 847.7 MB/s (668–980) | +565.4% | 8061.6 MB/s (7608–8157) | 2218.4 MB/s (1827–2450) | +263.4% |
| `vless-tls-vision` | 6036.1 MB/s (5709–6303) | 822.5 MB/s (743–948) | +633.8% | 7674.5 MB/s (7165–7974) | 2193.5 MB/s (1690–2606) | +249.9% |
| `vless-reality-vision` | 5794.0 MB/s (5539–5901) | 729.5 MB/s (716–976) | +694.2% | 7501.5 MB/s (7241–7887) | 2118.7 MB/s (1918–2435) | +254.1% |
| `trojan-tls` | 6008.6 MB/s (5637–6291) | 963.9 MB/s (906–989) | +523.3% | 7651.1 MB/s (6892–8157) | 2423.4 MB/s (2026–2497) | +215.7% |
| `hysteria2` | 5789.8 MB/s (5714–6504) | 920.7 MB/s (685–991) | +528.8% | 7535.4 MB/s (7423–8093) | 2400.0 MB/s (2206–3042) | +214.0% |
| `snell-v6` | 5553.5 MB/s (5531–5881) | 883.6 MB/s (587–1020) | +528.5% | 7381.6 MB/s (7308–7849) | 2098.1 MB/s (1818–2138) | +251.8% |
| `vmess` | 5607.6 MB/s (5247–5701) | - | - | 7290.3 MB/s (7028–7486) | - | - |
| `anytls` | 5582.8 MB/s (5493–5949) | - | - | 7640.1 MB/s (6873–8211) | - | - |
| `tuic` | 5850.9 MB/s (5563–6141) | - | - | 7556.2 MB/s (7003–8511) | - | - |
| `naive` | 5526.6 MB/s (5373–6037) | - | - | 7344.0 MB/s (7140–7595) | - | - |

### 4. Client Swap (`honk` client → `honk` server vs `concord` client → `honk` server)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `concord`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 6330.3 MB/s (5596–6624) | 1673.9 MB/s (1282–1737) | +278.2% | 7834.6 MB/s (5789–7920) | 2116.8 MB/s (1098–2691) | +270.1% | 2.12 / 2.60 ms |
| `ss-chacha20` | 5715.5 MB/s (5492–6523) | 1149.8 MB/s (1101–1170) | +397.1% | 7052.6 MB/s (6172–7408) | 1693.4 MB/s (1525–1838) | +316.5% | 2.06 / 3.11 ms |
| `ss-2022` | 5879.0 MB/s (5832–6059) | 2464.1 MB/s (2311–2586) | +138.6% | 7824.3 MB/s (6740–8058) | 3126.0 MB/s (3015–3304) | +150.3% | 2.12 / 2.77 ms |
| `ss-2022-multi` | 5858.1 MB/s (5294–6031) | 2433.4 MB/s (2406–2632) | +140.7% | 7590.1 MB/s (7268–7796) | 3309.3 MB/s (3045–3395) | +129.4% | 2.04 / 3.35 ms |
| `vless-plain` | 5640.6 MB/s (5467–5822) | 2232.5 MB/s (1975–2332) | +152.7% | 8061.6 MB/s (7608–8157) | 3983.4 MB/s (3593–4386) | +102.4% | 2.11 / 2.51 ms |
| `vless-tls-vision` | 6036.1 MB/s (5709–6303) | 1673.6 MB/s (1578–1764) | +260.7% | 7674.5 MB/s (7165–7974) | 2701.4 MB/s (2501–2889) | +184.1% | 2.06 / 5.60 ms |
| `vless-reality-vision` | 5794.0 MB/s (5539–5901) | - | - | 7501.5 MB/s (7241–7887) | - | - | 2.42 / - ms |
| `trojan-tls` | 6008.6 MB/s (5637–6291) | 2284.5 MB/s (2256–2372) | +163.0% | 7651.1 MB/s (6892–8157) | 3039.0 MB/s (2795–3102) | +151.8% | 2.03 / 3.56 ms |
| `hysteria2` | 5789.8 MB/s (5714–6504) | 733.6 MB/s (636–748) | +689.2% | 7535.4 MB/s (7423–8093) | 742.0 MB/s (721–754) | +915.5% | 2.17 / 2.67 ms |
| `snell-v6` | 5553.5 MB/s (5531–5881) | 1763.1 MB/s (1708–1807) | +215.0% | 7381.6 MB/s (7308–7849) | 2642.6 MB/s (2551–2785) | +179.3% | 2.16 / 3.14 ms |
| `vmess` | 5607.6 MB/s (5247–5701) | - | - | 7290.3 MB/s (7028–7486) | - | - | 2.03 / - ms |
| `anytls` | 5582.8 MB/s (5493–5949) | - | - | 7640.1 MB/s (6873–8211) | - | - | 2.14 / - ms |
| `tuic` | 5850.9 MB/s (5563–6141) | - | - | 7556.2 MB/s (7003–8511) | - | - | 1.94 / - ms |
| `naive` | 5526.6 MB/s (5373–6037) | - | - | 7344.0 MB/s (7140–7595) | - | - | 2.06 / - ms |

### 5. Client Swap (`honk` client → `honk` server vs `sing-box` client → `honk` server)

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sing-box`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 6330.3 MB/s (5596–6624) | 892.8 MB/s (819–940) | +609.0% | 7834.6 MB/s (5789–7920) | 1656.4 MB/s (1476–1739) | +373.0% | 2.12 / 2.79 ms |
| `ss-chacha20` | 5715.5 MB/s (5492–6523) | 758.8 MB/s (700–768) | +653.2% | 7052.6 MB/s (6172–7408) | 1036.2 MB/s (985–1356) | +580.6% | 2.06 / 3.43 ms |
| `ss-2022` | 5879.0 MB/s (5832–6059) | 1664.8 MB/s (1602–1771) | +253.1% | 7824.3 MB/s (6740–8058) | 2337.5 MB/s (2145–2578) | +234.7% | 2.12 / 3.13 ms |
| `ss-2022-multi` | 5858.1 MB/s (5294–6031) | 1621.3 MB/s (1528–1791) | +261.3% | 7590.1 MB/s (7268–7796) | 2356.8 MB/s (2240–2577) | +222.0% | 2.04 / 3.56 ms |
| `vless-plain` | 5640.6 MB/s (5467–5822) | 5212.7 MB/s (4649–5565) | +8.2% | 8061.6 MB/s (7608–8157) | 4446.1 MB/s (3719–4609) | +81.3% | 2.11 / 2.81 ms |
| `vless-tls-vision` | 6036.1 MB/s (5709–6303) | 1001.6 MB/s (956–1018) | +502.6% | 7674.5 MB/s (7165–7974) | 1711.1 MB/s (1624–1908) | +348.5% | 2.06 / 12.22 ms |
| `vless-reality-vision` | 5794.0 MB/s (5539–5901) | - | - | 7501.5 MB/s (7241–7887) | - | - | 2.42 / - ms |
| `trojan-tls` | 6008.6 MB/s (5637–6291) | 989.4 MB/s (932–1028) | +507.3% | 7651.1 MB/s (6892–8157) | 1753.5 MB/s (1625–1966) | +336.3% | 2.03 / 7.48 ms |
| `hysteria2` | 5789.8 MB/s (5714–6504) | 508.4 MB/s (474–523) | +1038.7% | 7535.4 MB/s (7423–8093) | 471.6 MB/s (464–498) | +1497.8% | 2.17 / 3.52 ms |
| `snell-v6` | 5553.5 MB/s (5531–5881) | 839.9 MB/s (734–860) | +561.2% | 7381.6 MB/s (7308–7849) | 1500.2 MB/s (1276–1723) | +392.0% | 2.16 / 3.27 ms |
| `vmess` | 5607.6 MB/s (5247–5701) | 860.5 MB/s (839–894) | +551.6% | 7290.3 MB/s (7028–7486) | 1492.1 MB/s (1282–1598) | +388.6% | 2.03 / 4.02 ms |
| `anytls` | 5582.8 MB/s (5493–5949) | 1034.8 MB/s (962–1100) | +439.5% | 7640.1 MB/s (6873–8211) | 1604.4 MB/s (1532–1708) | +376.2% | 2.14 / 4.43 ms |
| `tuic` | 5850.9 MB/s (5563–6141) | 424.9 MB/s (413–429) | +1277.2% | 7556.2 MB/s (7003–8511) | 439.1 MB/s (427–461) | +1620.8% | 1.94 / 3.30 ms |
| `naive` | 5526.6 MB/s (5373–6037) | - | - | 7344.0 MB/s (7140–7595) | - | - | 2.06 / - ms |
