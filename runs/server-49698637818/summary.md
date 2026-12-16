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
| `ss-aes256` | **2305.9 MB/s (2161–2338)** | 1283.3 MB/s (1132–1313) | +79.7% | **2850.6 MB/s (2512–3029)** | 1853.3 MB/s (1725–2034) | +53.8% | 2.09 / 3.35 ms |
| `ss-chacha20` | **1207.6 MB/s (1184–1230)** | 918.7 MB/s (900–961) | +31.4% | **1473.4 MB/s (1373–1567)** | 1270.8 MB/s (1232–1299) | +15.9% | 2.18 / 2.51 ms |
| `ss-2022` | **2020.4 MB/s (1609–2113)** | 1716.7 MB/s (1597–1946) | +17.7% | **2566.0 MB/s (2446–2627)** | 2316.8 MB/s (2035–2503) | +10.8% | 2.94 / 3.22 ms |
| `ss-2022-multi` | **1626.7 MB/s (1613–1725)** | 1570.7 MB/s (1423–1828) | +3.6% | **2627.0 MB/s (2568–2681)** | 2118.7 MB/s (1684–2198) | +24.0% | 2.50 / 4.39 ms |
| `vless-plain` | **4463.0 MB/s (3491–5084)** | 3293.8 MB/s (3080–3782) | +35.5% | **4772.8 MB/s (4434–5200)** | 4145.6 MB/s (4123–4287) | +15.1% | 2.69 / 2.76 ms |
| `vless-tls-vision` | **2165.2 MB/s (1874–2290)** | 1167.4 MB/s (1131–1233) | +85.5% | **2632.6 MB/s (2473–2717)** | 1681.0 MB/s (1615–1742) | +56.6% | 5.81 / 9.00 ms |
| `vless-reality-vision` | **1929.4 MB/s (1866–2232)** | 1312.5 MB/s (1155–1346) | +47.0% | **2647.0 MB/s (2559–2726)** | 1707.9 MB/s (1642–1722) | +55.0% | 4.16 / 27.19 ms |
| `trojan-tls` | **2401.6 MB/s (2120–2598)** | 1443.6 MB/s (1331–1597) | +66.4% | **2912.7 MB/s (2862–3038)** | 1977.3 MB/s (1905–2024) | +47.3% | 3.26 / 9.20 ms |
| `hysteria2` | **878.2 MB/s (753–917)** | 563.6 MB/s (532–572) | +55.8% | **863.3 MB/s (852–897)** | 492.5 MB/s (483–502) | +75.3% | 2.53 / 3.45 ms |
| `snell-v6` | **2012.2 MB/s (1863–2180)** | 1050.7 MB/s (920–1089) | +91.5% | **2581.3 MB/s (2474–2678)** | 1586.2 MB/s (1441–1628) | +62.7% | 3.27 / 3.66 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2305.9 MB/s (2161–2338) | 1360.8 MB/s (1335–1382) | +69.5% | 2850.6 MB/s (2512–3029) | 2558.7 MB/s (2402–2690) | +11.4% |
| `ss-chacha20` | 1207.6 MB/s (1184–1230) | 831.7 MB/s (825–993) | +45.2% | 1473.4 MB/s (1373–1567) | 1523.8 MB/s (1515–1537) | -3.3% |
| `ss-2022` | 2020.4 MB/s (1609–2113) | 1741.6 MB/s (1622–1825) | +16.0% | 2566.0 MB/s (2446–2627) | 2593.6 MB/s (2416–2748) | -1.1% |
| `ss-2022-multi` | 1626.7 MB/s (1613–1725) | - | - | 2627.0 MB/s (2568–2681) | - | - |
| `vless-plain` | 4463.0 MB/s (3491–5084) | 3760.5 MB/s (3562–3846) | +18.7% | 4772.8 MB/s (4434–5200) | 5829.4 MB/s (5190–5859) | -18.1% |
| `vless-tls-vision` | 2165.2 MB/s (1874–2290) | 1903.0 MB/s (1628–2101) | +13.8% | 2632.6 MB/s (2473–2717) | 2582.6 MB/s (2416–2663) | +1.9% |
| `vless-reality-vision` | 1929.4 MB/s (1866–2232) | - | - | 2647.0 MB/s (2559–2726) | - | - |
| `trojan-tls` | 2401.6 MB/s (2120–2598) | 1794.2 MB/s (1607–1951) | +33.8% | 2912.7 MB/s (2862–3038) | 2858.1 MB/s (2694–2871) | +1.9% |
| `hysteria2` | 878.2 MB/s (753–917) | 622.2 MB/s (613–643) | +41.2% | 863.3 MB/s (852–897) | 683.5 MB/s (660–698) | +26.3% |
| `snell-v6` | 2012.2 MB/s (1863–2180) | 1297.7 MB/s (1228–1375) | +55.1% | 2581.3 MB/s (2474–2678) | 2148.2 MB/s (2103–2295) | +20.2% |

### 4. Client Swap (`honk` client → `honk` server vs `concord` client → `honk` server)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `concord`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2305.9 MB/s (2161–2338) | 1823.2 MB/s (1702–2094) | +26.5% | 2850.6 MB/s (2512–3029) | 2883.9 MB/s (2799–3012) | -1.2% | 2.09 / 2.35 ms |
| `ss-chacha20` | 1207.6 MB/s (1184–1230) | 1145.3 MB/s (1106–1191) | +5.4% | 1473.4 MB/s (1373–1567) | 1581.2 MB/s (1358–1617) | -6.8% | 2.18 / 2.79 ms |
| `ss-2022` | 2020.4 MB/s (1609–2113) | 2256.1 MB/s (2124–2553) | -10.4% | 2566.0 MB/s (2446–2627) | 3177.2 MB/s (2950–3330) | -19.2% | 2.94 / 2.38 ms |
| `ss-2022-multi` | 1626.7 MB/s (1613–1725) | 2289.0 MB/s (2191–2465) | -28.9% | 2627.0 MB/s (2568–2681) | 3156.3 MB/s (2862–3198) | -16.8% | 2.50 / 2.23 ms |
| `vless-plain` | 4463.0 MB/s (3491–5084) | 2808.1 MB/s (2494–3085) | +58.9% | 4772.8 MB/s (4434–5200) | 3760.8 MB/s (3412–3833) | +26.9% | 2.69 / 2.49 ms |
| `vless-tls-vision` | 2165.2 MB/s (1874–2290) | 1846.1 MB/s (1526–1858) | +17.3% | 2632.6 MB/s (2473–2717) | 2631.2 MB/s (2583–2734) | +0.1% | 5.81 / 3.84 ms |
| `vless-reality-vision` | 1929.4 MB/s (1866–2232) | - | - | 2647.0 MB/s (2559–2726) | - | - | 4.16 / - ms |
| `trojan-tls` | 2401.6 MB/s (2120–2598) | 2181.9 MB/s (2063–2446) | +10.1% | 2912.7 MB/s (2862–3038) | 2709.4 MB/s (2612–2790) | +7.5% | 3.26 / 5.01 ms |
| `hysteria2` | 878.2 MB/s (753–917) | 834.2 MB/s (742–885) | +5.3% | 863.3 MB/s (852–897) | 858.6 MB/s (838–885) | +0.5% | 2.53 / 2.48 ms |
| `snell-v6` | 2012.2 MB/s (1863–2180) | 1831.5 MB/s (1552–2188) | +9.9% | 2581.3 MB/s (2474–2678) | 2551.0 MB/s (2445–2577) | +1.2% | 3.27 / 2.74 ms |

### 5. Client Swap (`honk` client → `honk` server vs `sing-box` client → `honk` server)

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sing-box`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2305.9 MB/s (2161–2338) | 1255.9 MB/s (1249–1369) | +83.6% | 2850.6 MB/s (2512–3029) | 2202.5 MB/s (2091–2306) | +29.4% | 2.09 / 2.76 ms |
| `ss-chacha20` | 1207.6 MB/s (1184–1230) | 1037.6 MB/s (968–1071) | +16.4% | 1473.4 MB/s (1373–1567) | 1415.6 MB/s (1330–1449) | +4.1% | 2.18 / 2.40 ms |
| `ss-2022` | 2020.4 MB/s (1609–2113) | 1778.2 MB/s (1640–2330) | +13.6% | 2566.0 MB/s (2446–2627) | 2807.5 MB/s (2654–2850) | -8.6% | 2.94 / 3.04 ms |
| `ss-2022-multi` | 1626.7 MB/s (1613–1725) | 1819.7 MB/s (1782–1990) | -10.6% | 2627.0 MB/s (2568–2681) | 2791.3 MB/s (2418–2980) | -5.9% | 2.50 / 2.62 ms |
| `vless-plain` | 4463.0 MB/s (3491–5084) | 3218.7 MB/s (2925–3811) | +38.7% | 4772.8 MB/s (4434–5200) | 4494.1 MB/s (4235–4676) | +6.2% | 2.69 / 2.90 ms |
| `vless-tls-vision` | 2165.2 MB/s (1874–2290) | 1346.3 MB/s (1294–1396) | +60.8% | 2632.6 MB/s (2473–2717) | 2155.8 MB/s (1879–2411) | +22.1% | 5.81 / 4.31 ms |
| `vless-reality-vision` | 1929.4 MB/s (1866–2232) | - | - | 2647.0 MB/s (2559–2726) | - | - | 4.16 / - ms |
| `trojan-tls` | 2401.6 MB/s (2120–2598) | 1384.0 MB/s (1333–1556) | +73.5% | 2912.7 MB/s (2862–3038) | 2159.5 MB/s (2052–2237) | +34.9% | 3.26 / 6.61 ms |
| `hysteria2` | 878.2 MB/s (753–917) | 593.3 MB/s (587–630) | +48.0% | 863.3 MB/s (852–897) | 557.6 MB/s (519–562) | +54.8% | 2.53 / 2.94 ms |
| `snell-v6` | 2012.2 MB/s (1863–2180) | 1200.8 MB/s (1110–1236) | +67.6% | 2581.3 MB/s (2474–2678) | 1942.7 MB/s (1848–2032) | +32.9% | 3.27 / 4.36 ms |
