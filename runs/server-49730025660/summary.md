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
| `ss-aes256` | **2955.3 MB/s (2548–2983)** | 759.3 MB/s (741–835) | +289.2% | **3116.8 MB/s (3005–3585)** | 1430.6 MB/s (1286–1515) | +117.9% | 2.44 / 3.25 ms |
| `ss-chacha20` | **1359.1 MB/s (1307–1448)** | 716.2 MB/s (679–747) | +89.8% | **1949.7 MB/s (1868–2205)** | 1312.1 MB/s (1275–1369) | +48.6% | 2.24 / 3.25 ms |
| `ss-2022` | **2526.7 MB/s (2387–2999)** | 1561.5 MB/s (1417–1662) | +61.8% | **3626.5 MB/s (3222–3735)** | 2188.0 MB/s (2087–2461) | +65.7% | 2.31 / 2.97 ms |
| `ss-2022-multi` | **2705.4 MB/s (2259–3006)** | 1481.5 MB/s (1405–1595) | +82.6% | **3743.4 MB/s (3699–3779)** | 2215.9 MB/s (2105–2459) | +68.9% | 2.25 / 2.47 ms |
| `vless-plain` | **4514.4 MB/s (4422–4690)** | 3623.5 MB/s (3477–3757) | +24.6% | **5950.2 MB/s (5547–6053)** | 4575.1 MB/s (4231–4984) | +30.1% | 2.69 / 3.87 ms |
| `vless-tls-vision` | **2609.9 MB/s (2522–2901)** | 937.6 MB/s (878–1059) | +178.4% | **3322.5 MB/s (3247–3413)** | 1443.6 MB/s (1274–1535) | +130.1% | 4.30 / 11.18 ms |
| `vless-reality-vision` | **1412.9 MB/s (1368–1703)** | 946.6 MB/s (896–955) | +49.3% | **2916.5 MB/s (2674–3001)** | 1464.4 MB/s (1383–1552) | +99.2% | 6.58 / 22.98 ms |
| `trojan-tls` | **2875.1 MB/s (2629–2989)** | 992.3 MB/s (919–1039) | +189.7% | **3606.7 MB/s (3214–3628)** | 1741.8 MB/s (1650–1765) | +107.1% | 3.49 / 8.38 ms |
| `hysteria2` | **819.4 MB/s (729–872)** | 570.6 MB/s (555–632) | +43.6% | **793.4 MB/s (758–814)** | 541.8 MB/s (522–560) | +46.4% | 2.28 / 2.88 ms |
| `snell-v6` | **2464.7 MB/s (2243–2606)** | 614.6 MB/s (567–687) | +301.0% | **3356.9 MB/s (3222–3444)** | 1219.3 MB/s (1091–1292) | +175.3% | 2.63 / 4.11 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2955.3 MB/s (2548–2983) | 1182.4 MB/s (1139–1363) | +149.9% | 3116.8 MB/s (3005–3585) | 2718.9 MB/s (2588–2788) | +14.6% |
| `ss-chacha20` | 1359.1 MB/s (1307–1448) | 877.8 MB/s (862–879) | +54.8% | 1949.7 MB/s (1868–2205) | 1840.1 MB/s (1740–1886) | +6.0% |
| `ss-2022` | 2526.7 MB/s (2387–2999) | 1761.4 MB/s (1622–2094) | +43.5% | 3626.5 MB/s (3222–3735) | 3121.4 MB/s (3000–3341) | +16.2% |
| `ss-2022-multi` | 2705.4 MB/s (2259–3006) | - | - | 3743.4 MB/s (3699–3779) | - | - |
| `vless-plain` | 4514.4 MB/s (4422–4690) | 2989.5 MB/s (2961–3644) | +51.0% | 5950.2 MB/s (5547–6053) | 4929.2 MB/s (4377–5113) | +20.7% |
| `vless-tls-vision` | 2609.9 MB/s (2522–2901) | 1900.2 MB/s (1731–2024) | +37.4% | 3322.5 MB/s (3247–3413) | 2904.6 MB/s (2640–2995) | +14.4% |
| `vless-reality-vision` | 1412.9 MB/s (1368–1703) | - | - | 2916.5 MB/s (2674–3001) | - | - |
| `trojan-tls` | 2875.1 MB/s (2629–2989) | 1902.6 MB/s (1681–1940) | +51.1% | 3606.7 MB/s (3214–3628) | 3219.6 MB/s (3169–3229) | +12.0% |
| `hysteria2` | 819.4 MB/s (729–872) | 608.2 MB/s (588–610) | +34.7% | 793.4 MB/s (758–814) | 680.9 MB/s (671–692) | +16.5% |
| `snell-v6` | 2464.7 MB/s (2243–2606) | 1560.9 MB/s (1261–1594) | +57.9% | 3356.9 MB/s (3222–3444) | 2621.9 MB/s (2528–2857) | +28.0% |

### 4. Client Swap (`honk` client → `honk` server vs `concord` client → `honk` server)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `concord`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2955.3 MB/s (2548–2983) | 1786.6 MB/s (1758–1794) | +65.4% | 3116.8 MB/s (3005–3585) | 2992.8 MB/s (2821–3118) | +4.1% | 2.44 / 2.78 ms |
| `ss-chacha20` | 1359.1 MB/s (1307–1448) | 1157.5 MB/s (1102–1205) | +17.4% | 1949.7 MB/s (1868–2205) | 1797.0 MB/s (1777–1948) | +8.5% | 2.24 / 2.38 ms |
| `ss-2022` | 2526.7 MB/s (2387–2999) | 2481.1 MB/s (2448–2613) | +1.8% | 3626.5 MB/s (3222–3735) | 3389.4 MB/s (3291–3434) | +7.0% | 2.31 / 2.24 ms |
| `ss-2022-multi` | 2705.4 MB/s (2259–3006) | 2439.1 MB/s (2204–2486) | +10.9% | 3743.4 MB/s (3699–3779) | 3557.0 MB/s (3510–3572) | +5.2% | 2.25 / 2.45 ms |
| `vless-plain` | 4514.4 MB/s (4422–4690) | 2592.2 MB/s (2286–2649) | +74.2% | 5950.2 MB/s (5547–6053) | 4168.6 MB/s (3725–4286) | +42.7% | 2.69 / 2.35 ms |
| `vless-tls-vision` | 2609.9 MB/s (2522–2901) | 1695.8 MB/s (1541–1934) | +53.9% | 3322.5 MB/s (3247–3413) | 2845.8 MB/s (2715–2962) | +16.8% | 4.30 / 3.49 ms |
| `vless-reality-vision` | 1412.9 MB/s (1368–1703) | - | - | 2916.5 MB/s (2674–3001) | - | - | 6.58 / - ms |
| `trojan-tls` | 2875.1 MB/s (2629–2989) | 2196.0 MB/s (2170–2257) | +30.9% | 3606.7 MB/s (3214–3628) | 3027.5 MB/s (2925–3198) | +19.1% | 3.49 / 6.34 ms |
| `hysteria2` | 819.4 MB/s (729–872) | 760.0 MB/s (658–804) | +7.8% | 793.4 MB/s (758–814) | 726.9 MB/s (704–736) | +9.2% | 2.28 / 2.19 ms |
| `snell-v6` | 2464.7 MB/s (2243–2606) | 1911.4 MB/s (1802–2066) | +28.9% | 3356.9 MB/s (3222–3444) | 2883.8 MB/s (2759–2967) | +16.4% | 2.63 / 2.89 ms |

### 5. Client Swap (`honk` client → `honk` server vs `sing-box` client → `honk` server)

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sing-box`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2955.3 MB/s (2548–2983) | 977.8 MB/s (904–997) | +202.2% | 3116.8 MB/s (3005–3585) | 1943.3 MB/s (1748–2014) | +60.4% | 2.44 / 3.46 ms |
| `ss-chacha20` | 1359.1 MB/s (1307–1448) | 787.9 MB/s (734–867) | +72.5% | 1949.7 MB/s (1868–2205) | 1516.6 MB/s (1370–1674) | +28.6% | 2.24 / 3.24 ms |
| `ss-2022` | 2526.7 MB/s (2387–2999) | 1644.5 MB/s (1560–1743) | +53.6% | 3626.5 MB/s (3222–3735) | 2582.1 MB/s (2321–2627) | +40.4% | 2.31 / 3.08 ms |
| `ss-2022-multi` | 2705.4 MB/s (2259–3006) | 1593.9 MB/s (1557–1666) | +69.7% | 3743.4 MB/s (3699–3779) | 2568.8 MB/s (2078–2607) | +45.7% | 2.25 / 2.85 ms |
| `vless-plain` | 4514.4 MB/s (4422–4690) | 5164.2 MB/s (5041–5439) | -12.6% | 5950.2 MB/s (5547–6053) | 5440.4 MB/s (5273–5688) | +9.4% | 2.69 / 2.65 ms |
| `vless-tls-vision` | 2609.9 MB/s (2522–2901) | 962.7 MB/s (897–1030) | +171.1% | 3322.5 MB/s (3247–3413) | 1917.7 MB/s (1646–1997) | +73.3% | 4.30 / 8.97 ms |
| `vless-reality-vision` | 1412.9 MB/s (1368–1703) | - | - | 2916.5 MB/s (2674–3001) | - | - | 6.58 / - ms |
| `trojan-tls` | 2875.1 MB/s (2629–2989) | 965.9 MB/s (901–1066) | +197.7% | 3606.7 MB/s (3214–3628) | 1811.6 MB/s (1625–1986) | +99.1% | 3.49 / 7.64 ms |
| `hysteria2` | 819.4 MB/s (729–872) | 534.0 MB/s (411–581) | +53.4% | 793.4 MB/s (758–814) | 502.1 MB/s (483–513) | +58.0% | 2.28 / 2.55 ms |
| `snell-v6` | 2464.7 MB/s (2243–2606) | 805.8 MB/s (693–839) | +205.9% | 3356.9 MB/s (3222–3444) | 1500.2 MB/s (1448–1738) | +123.8% | 2.63 / 3.93 ms |
