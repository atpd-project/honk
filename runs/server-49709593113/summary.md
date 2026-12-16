## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `Intel(R) Xeon(R) 6973P-C` (4 vCPU, 15.6 GiB RAM, Linux/x86_64) | **Tier**: `fast`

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
| `ss-aes256` | **2152.9 MB/s (1805–2311)** | 962.0 MB/s (955–1021) | +123.8% | **2594.9 MB/s (2358–2852)** | 1794.4 MB/s (1669–1858) | +44.6% | 2.96 / 3.73 ms |
| `ss-chacha20` | **1233.1 MB/s (1102–1310)** | 644.5 MB/s (614–706) | +91.3% | **1593.2 MB/s (1463–1650)** | 1117.2 MB/s (1091–1158) | +42.6% | 2.77 / 3.38 ms |
| `ss-2022` | **2341.5 MB/s (2065–2407)** | 1653.5 MB/s (1355–1788) | +41.6% | **2927.8 MB/s (2637–3026)** | 2247.9 MB/s (2116–2370) | +30.2% | 2.87 / 4.23 ms |
| `ss-2022-multi` | **2584.3 MB/s (2289–2654)** | 1398.6 MB/s (1297–1624) | +84.8% | **2882.5 MB/s (2766–3026)** | 2238.6 MB/s (2218–2477) | +28.8% | 2.88 / 4.35 ms |
| `vless-plain` | **3648.1 MB/s (2424–3883)** | 2746.9 MB/s (2279–3022) | +32.8% | **4775.3 MB/s (3964–5323)** | 4026.0 MB/s (3707–4406) | +18.6% | 3.03 / 2.73 ms |
| `vless-tls-vision` | **1904.6 MB/s (1877–1947)** | 1034.7 MB/s (961–1082) | +84.1% | **2286.4 MB/s (2164–2626)** | 1628.8 MB/s (1506–1744) | +40.4% | 6.04 / 9.34 ms |
| `vless-reality-vision` | **1712.9 MB/s (1704–2191)** | 995.8 MB/s (939–1065) | +72.0% | **2609.7 MB/s (2425–2711)** | 1520.6 MB/s (1439–1561) | +71.6% | 5.74 / 25.53 ms |
| `trojan-tls` | **2227.5 MB/s (1902–2397)** | 1033.6 MB/s (1017–1161) | +115.5% | **2862.0 MB/s (2636–2895)** | 1717.2 MB/s (1516–1790) | +66.7% | 5.44 / 7.16 ms |
| `hysteria2` | **735.2 MB/s (637–783)** | 492.0 MB/s (471–513) | +49.4% | **731.2 MB/s (710–758)** | 505.3 MB/s (474–517) | +44.7% | 3.07 / 3.66 ms |
| `snell-v6` | **1915.6 MB/s (1845–2227)** | 760.7 MB/s (741–816) | +151.8% | **2576.4 MB/s (2435–2633)** | 1411.1 MB/s (1376–1512) | +82.6% | 2.98 / 5.28 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2152.9 MB/s (1805–2311) | 1175.6 MB/s (1106–1397) | +83.1% | 2594.9 MB/s (2358–2852) | 2165.8 MB/s (2039–2300) | +19.8% |
| `ss-chacha20` | 1233.1 MB/s (1102–1310) | 875.6 MB/s (846–902) | +40.8% | 1593.2 MB/s (1463–1650) | 1458.4 MB/s (1407–1496) | +9.2% |
| `ss-2022` | 2341.5 MB/s (2065–2407) | 1643.9 MB/s (1439–1696) | +42.4% | 2927.8 MB/s (2637–3026) | 2550.7 MB/s (2409–2653) | +14.8% |
| `ss-2022-multi` | 2584.3 MB/s (2289–2654) | - | - | 2882.5 MB/s (2766–3026) | - | - |
| `vless-plain` | 3648.1 MB/s (2424–3883) | 3375.9 MB/s (2842–3530) | +8.1% | 4775.3 MB/s (3964–5323) | 4439.8 MB/s (4222–4995) | +7.6% |
| `vless-tls-vision` | 1904.6 MB/s (1877–1947) | 1614.5 MB/s (1343–1652) | +18.0% | 2286.4 MB/s (2164–2626) | 2486.3 MB/s (2206–2499) | -8.0% |
| `vless-reality-vision` | 1712.9 MB/s (1704–2191) | - | - | 2609.7 MB/s (2425–2711) | - | - |
| `trojan-tls` | 2227.5 MB/s (1902–2397) | 1723.1 MB/s (1463–1782) | +29.3% | 2862.0 MB/s (2636–2895) | 2555.7 MB/s (2381–2732) | +12.0% |
| `hysteria2` | 735.2 MB/s (637–783) | 516.5 MB/s (469–538) | +42.3% | 731.2 MB/s (710–758) | 612.3 MB/s (534–630) | +19.4% |
| `snell-v6` | 1915.6 MB/s (1845–2227) | 1196.2 MB/s (1130–1198) | +60.1% | 2576.4 MB/s (2435–2633) | 1939.6 MB/s (1792–2014) | +32.8% |

### 4. Client Swap (`honk` client → `honk` server vs `concord` client → `honk` server)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `concord`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2152.9 MB/s (1805–2311) | 1969.6 MB/s (1951–2206) | +9.3% | 2594.9 MB/s (2358–2852) | 2654.2 MB/s (2525–2698) | -2.2% | 2.96 / 2.84 ms |
| `ss-chacha20` | 1233.1 MB/s (1102–1310) | 1128.1 MB/s (1035–1228) | +9.3% | 1593.2 MB/s (1463–1650) | 1348.8 MB/s (1270–1450) | +18.1% | 2.77 / 3.23 ms |
| `ss-2022` | 2341.5 MB/s (2065–2407) | 2004.3 MB/s (1925–2142) | +16.8% | 2927.8 MB/s (2637–3026) | 2803.2 MB/s (2541–2942) | +4.4% | 2.87 / 2.86 ms |
| `ss-2022-multi` | 2584.3 MB/s (2289–2654) | 1806.1 MB/s (1748–2332) | +43.1% | 2882.5 MB/s (2766–3026) | 2740.3 MB/s (2574–2795) | +5.2% | 2.88 / 2.89 ms |
| `vless-plain` | 3648.1 MB/s (2424–3883) | 2527.1 MB/s (2113–2742) | +44.4% | 4775.3 MB/s (3964–5323) | 3321.2 MB/s (3145–3473) | +43.8% | 3.03 / 2.96 ms |
| `vless-tls-vision` | 1904.6 MB/s (1877–1947) | 1664.7 MB/s (1598–1883) | +14.4% | 2286.4 MB/s (2164–2626) | 2350.5 MB/s (2211–2442) | -2.7% | 6.04 / 5.09 ms |
| `vless-reality-vision` | 1712.9 MB/s (1704–2191) | - | - | 2609.7 MB/s (2425–2711) | - | - | 5.74 / - ms |
| `trojan-tls` | 2227.5 MB/s (1902–2397) | 1928.6 MB/s (1853–1946) | +15.5% | 2862.0 MB/s (2636–2895) | 2642.2 MB/s (2532–2754) | +8.3% | 5.44 / 4.23 ms |
| `hysteria2` | 735.2 MB/s (637–783) | 698.8 MB/s (600–758) | +5.2% | 731.2 MB/s (710–758) | 728.5 MB/s (659–759) | +0.4% | 3.07 / 2.98 ms |
| `snell-v6` | 1915.6 MB/s (1845–2227) | 1967.9 MB/s (1900–2070) | -2.7% | 2576.4 MB/s (2435–2633) | 2287.5 MB/s (2243–2396) | +12.6% | 2.98 / 4.02 ms |

### 5. Client Swap (`honk` client → `honk` server vs `sing-box` client → `honk` server)

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sing-box`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2152.9 MB/s (1805–2311) | 994.9 MB/s (965–1025) | +116.4% | 2594.9 MB/s (2358–2852) | 2036.5 MB/s (1834–2147) | +27.4% | 2.96 / 2.94 ms |
| `ss-chacha20` | 1233.1 MB/s (1102–1310) | 796.6 MB/s (713–805) | +54.8% | 1593.2 MB/s (1463–1650) | 1289.2 MB/s (1265–1399) | +23.6% | 2.77 / 3.23 ms |
| `ss-2022` | 2341.5 MB/s (2065–2407) | 1627.7 MB/s (1466–1869) | +43.9% | 2927.8 MB/s (2637–3026) | 2575.3 MB/s (2384–2795) | +13.7% | 2.87 / 3.29 ms |
| `ss-2022-multi` | 2584.3 MB/s (2289–2654) | 1670.6 MB/s (1426–1726) | +54.7% | 2882.5 MB/s (2766–3026) | 1973.1 MB/s (1892–2270) | +46.1% | 2.88 / 3.01 ms |
| `vless-plain` | 3648.1 MB/s (2424–3883) | 2554.2 MB/s (2353–3061) | +42.8% | 4775.3 MB/s (3964–5323) | 4228.1 MB/s (4062–4534) | +12.9% | 3.03 / 3.58 ms |
| `vless-tls-vision` | 1904.6 MB/s (1877–1947) | 1100.9 MB/s (1077–1198) | +73.0% | 2286.4 MB/s (2164–2626) | 2086.4 MB/s (1875–2200) | +9.6% | 6.04 / 7.63 ms |
| `vless-reality-vision` | 1712.9 MB/s (1704–2191) | - | - | 2609.7 MB/s (2425–2711) | - | - | 5.74 / - ms |
| `trojan-tls` | 2227.5 MB/s (1902–2397) | 1062.4 MB/s (970–1113) | +109.7% | 2862.0 MB/s (2636–2895) | 1959.2 MB/s (1902–2083) | +46.1% | 5.44 / 7.50 ms |
| `hysteria2` | 735.2 MB/s (637–783) | 549.0 MB/s (529–577) | +33.9% | 731.2 MB/s (710–758) | 504.2 MB/s (491–528) | +45.0% | 3.07 / 2.83 ms |
| `snell-v6` | 1915.6 MB/s (1845–2227) | 972.8 MB/s (951–996) | +96.9% | 2576.4 MB/s (2435–2633) | 1791.3 MB/s (1609–1966) | +43.8% | 2.98 / 3.71 ms |
