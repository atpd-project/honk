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
| `ss-aes256` | **2249.7 MB/s (2007–2357)** | 975.1 MB/s (912–1019) | +130.7% | **2629.4 MB/s (2298–2704)** | 1640.9 MB/s (1563–1824) | +60.2% | 2.95 / 3.24 ms |
| `ss-chacha20` | **1247.0 MB/s (1235–1272)** | 715.4 MB/s (670–745) | +74.3% | **1605.6 MB/s (1373–1643)** | 1268.8 MB/s (1155–1284) | +26.5% | 2.90 / 3.08 ms |
| `ss-2022` | **2193.7 MB/s (1731–2256)** | 1496.8 MB/s (1385–1649) | +46.6% | **2863.4 MB/s (2737–2923)** | 2118.2 MB/s (2044–2372) | +35.2% | 3.01 / 3.95 ms |
| `ss-2022-multi` | **2246.0 MB/s (1920–2476)** | 1557.9 MB/s (1425–1649) | +44.2% | **2715.8 MB/s (2617–2843)** | 2182.7 MB/s (2105–2224) | +24.4% | 3.15 / 4.02 ms |
| `vless-plain` | **3720.8 MB/s (3454–4178)** | 2632.5 MB/s (2460–3024) | +41.3% | **4670.4 MB/s (4366–4813)** | 3789.0 MB/s (3437–4049) | +23.3% | 3.12 / 3.35 ms |
| `vless-tls-vision` | **2033.4 MB/s (1897–2120)** | 1040.5 MB/s (1016–1083) | +95.4% | **2475.3 MB/s (2331–2512)** | 1609.4 MB/s (1580–1627) | +53.8% | 3.79 / 8.02 ms |
| `vless-reality-vision` | **1734.9 MB/s (1655–1961)** | 997.1 MB/s (946–1112) | +74.0% | **2385.2 MB/s (2307–2433)** | 1535.9 MB/s (1525–1655) | +55.3% | 4.24 / 25.64 ms |
| `trojan-tls` | **2308.8 MB/s (1942–2323)** | 992.4 MB/s (986–1030) | +132.6% | **2699.2 MB/s (2595–2794)** | 1734.9 MB/s (1545–1977) | +55.6% | 5.08 / 7.83 ms |
| `hysteria2` | **762.9 MB/s (648–818)** | 531.0 MB/s (490–579) | +43.7% | **777.3 MB/s (774–803)** | 458.9 MB/s (455–484) | +69.4% | 2.63 / 4.06 ms |
| `snell-v6` | **1949.7 MB/s (1821–2112)** | 807.3 MB/s (742–831) | +141.5% | **2526.5 MB/s (2390–2583)** | 1446.9 MB/s (1352–1514) | +74.6% | 2.95 / 3.86 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2249.7 MB/s (2007–2357) | 1116.7 MB/s (1070–1150) | +101.5% | 2629.4 MB/s (2298–2704) | 2168.7 MB/s (2098–2253) | +21.2% |
| `ss-chacha20` | 1247.0 MB/s (1235–1272) | 881.7 MB/s (832–911) | +41.4% | 1605.6 MB/s (1373–1643) | 1390.1 MB/s (1282–1499) | +15.5% |
| `ss-2022` | 2193.7 MB/s (1731–2256) | 1548.5 MB/s (1295–1641) | +41.7% | 2863.4 MB/s (2737–2923) | 2108.8 MB/s (2041–2137) | +35.8% |
| `ss-2022-multi` | 2246.0 MB/s (1920–2476) | - | - | 2715.8 MB/s (2617–2843) | - | - |
| `vless-plain` | 3720.8 MB/s (3454–4178) | 3550.2 MB/s (3070–3748) | +4.8% | 4670.4 MB/s (4366–4813) | 4959.2 MB/s (4306–5211) | -5.8% |
| `vless-tls-vision` | 2033.4 MB/s (1897–2120) | 1559.0 MB/s (1475–1681) | +30.4% | 2475.3 MB/s (2331–2512) | 2390.7 MB/s (2287–2489) | +3.5% |
| `vless-reality-vision` | 1734.9 MB/s (1655–1961) | - | - | 2385.2 MB/s (2307–2433) | - | - |
| `trojan-tls` | 2308.8 MB/s (1942–2323) | 1690.2 MB/s (1500–1782) | +36.6% | 2699.2 MB/s (2595–2794) | 2437.8 MB/s (2279–2488) | +10.7% |
| `hysteria2` | 762.9 MB/s (648–818) | 509.4 MB/s (507–537) | +49.8% | 777.3 MB/s (774–803) | 607.8 MB/s (608–631) | +27.9% |
| `snell-v6` | 1949.7 MB/s (1821–2112) | 1177.7 MB/s (1127–1216) | +65.6% | 2526.5 MB/s (2390–2583) | 2119.3 MB/s (1967–2185) | +19.2% |

### 4. Client Swap (`honk` client → `honk` server vs `concord` client → `honk` server)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `concord`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2249.7 MB/s (2007–2357) | 1787.8 MB/s (1462–2029) | +25.8% | 2629.4 MB/s (2298–2704) | 2640.0 MB/s (2480–2663) | -0.4% | 2.95 / 2.95 ms |
| `ss-chacha20` | 1247.0 MB/s (1235–1272) | 1233.1 MB/s (839–1235) | +1.1% | 1605.6 MB/s (1373–1643) | 1569.8 MB/s (1426–1587) | +2.3% | 2.90 / 3.47 ms |
| `ss-2022` | 2193.7 MB/s (1731–2256) | 1934.4 MB/s (1699–1976) | +13.4% | 2863.4 MB/s (2737–2923) | 2865.5 MB/s (2604–2996) | -0.1% | 3.01 / 2.61 ms |
| `ss-2022-multi` | 2246.0 MB/s (1920–2476) | 2414.5 MB/s (2252–2634) | -7.0% | 2715.8 MB/s (2617–2843) | 2727.1 MB/s (2526–2828) | -0.4% | 3.15 / 3.05 ms |
| `vless-plain` | 3720.8 MB/s (3454–4178) | 2615.7 MB/s (2152–3044) | +42.3% | 4670.4 MB/s (4366–4813) | 3208.6 MB/s (3014–3437) | +45.6% | 3.12 / 2.93 ms |
| `vless-tls-vision` | 2033.4 MB/s (1897–2120) | 1588.1 MB/s (1528–1990) | +28.0% | 2475.3 MB/s (2331–2512) | 2299.7 MB/s (2248–2336) | +7.6% | 3.79 / 7.19 ms |
| `vless-reality-vision` | 1734.9 MB/s (1655–1961) | - | - | 2385.2 MB/s (2307–2433) | - | - | 4.24 / - ms |
| `trojan-tls` | 2308.8 MB/s (1942–2323) | 1936.5 MB/s (1748–2269) | +19.2% | 2699.2 MB/s (2595–2794) | 2493.9 MB/s (2481–2563) | +8.2% | 5.08 / 5.04 ms |
| `hysteria2` | 762.9 MB/s (648–818) | 736.9 MB/s (637–755) | +3.5% | 777.3 MB/s (774–803) | 743.8 MB/s (733–781) | +4.5% | 2.63 / 2.91 ms |
| `snell-v6` | 1949.7 MB/s (1821–2112) | 1810.0 MB/s (1613–2036) | +7.7% | 2526.5 MB/s (2390–2583) | 2354.6 MB/s (2245–2355) | +7.3% | 2.95 / 3.25 ms |

### 5. Client Swap (`honk` client → `honk` server vs `sing-box` client → `honk` server)

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sing-box`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2249.7 MB/s (2007–2357) | 972.0 MB/s (901–1036) | +131.5% | 2629.4 MB/s (2298–2704) | 2079.5 MB/s (1928–2203) | +26.4% | 2.95 / 3.46 ms |
| `ss-chacha20` | 1247.0 MB/s (1235–1272) | 761.6 MB/s (700–794) | +63.7% | 1605.6 MB/s (1373–1643) | 1355.2 MB/s (1327–1507) | +18.5% | 2.90 / 2.86 ms |
| `ss-2022` | 2193.7 MB/s (1731–2256) | 1657.5 MB/s (1412–1771) | +32.3% | 2863.4 MB/s (2737–2923) | 2646.1 MB/s (2617–2732) | +8.2% | 3.01 / 3.50 ms |
| `ss-2022-multi` | 2246.0 MB/s (1920–2476) | 1709.1 MB/s (1551–1807) | +31.4% | 2715.8 MB/s (2617–2843) | 2667.9 MB/s (2391–2726) | +1.8% | 3.15 / 2.55 ms |
| `vless-plain` | 3720.8 MB/s (3454–4178) | 2903.6 MB/s (2385–3133) | +28.1% | 4670.4 MB/s (4366–4813) | 4413.7 MB/s (3795–4448) | +5.8% | 3.12 / 2.96 ms |
| `vless-tls-vision` | 2033.4 MB/s (1897–2120) | 1064.8 MB/s (1035–1106) | +91.0% | 2475.3 MB/s (2331–2512) | 1829.9 MB/s (1787–2003) | +35.3% | 3.79 / 4.67 ms |
| `vless-reality-vision` | 1734.9 MB/s (1655–1961) | - | - | 2385.2 MB/s (2307–2433) | - | - | 4.24 / - ms |
| `trojan-tls` | 2308.8 MB/s (1942–2323) | 1111.1 MB/s (1050–1192) | +107.8% | 2699.2 MB/s (2595–2794) | 1998.5 MB/s (1804–2048) | +35.1% | 5.08 / 7.51 ms |
| `hysteria2` | 762.9 MB/s (648–818) | 561.7 MB/s (495–583) | +35.8% | 777.3 MB/s (774–803) | 492.3 MB/s (490–517) | +57.9% | 2.63 / 2.96 ms |
| `snell-v6` | 1949.7 MB/s (1821–2112) | 935.0 MB/s (892–978) | +108.5% | 2526.5 MB/s (2390–2583) | 1837.0 MB/s (1820–2032) | +37.5% | 2.95 / 3.80 ms |
