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
| `ss-aes256` | **2717.8 MB/s (2670–2888)** | 763.4 MB/s (723–778) | +256.0% | **3197.6 MB/s (3076–3385)** | 1405.3 MB/s (1290–1480) | +127.5% | 2.45 / 4.37 ms |
| `ss-chacha20` | **1368.6 MB/s (1297–1408)** | 639.8 MB/s (490–658) | +113.9% | **1853.6 MB/s (1722–1997)** | 1239.2 MB/s (1179–1303) | +49.6% | 3.29 / 3.97 ms |
| `ss-2022` | **2613.0 MB/s (2164–2680)** | 1467.1 MB/s (1416–1549) | +78.1% | **3557.3 MB/s (3121–3665)** | 2115.6 MB/s (2009–2270) | +68.1% | 3.33 / 3.72 ms |
| `ss-2022-multi` | **2539.1 MB/s (2167–2623)** | 1567.2 MB/s (1471–1628) | +62.0% | **3211.7 MB/s (3164–3348)** | 2271.4 MB/s (1870–2354) | +41.4% | 2.58 / 3.44 ms |
| `vless-plain` | **3441.9 MB/s (2822–3577)** | 3281.9 MB/s (3151–3486) | +4.9% | **4419.8 MB/s (4191–4725)** | 3896.0 MB/s (3418–4102) | +13.4% | 2.68 / 3.08 ms |
| `vless-tls-vision` | **2228.4 MB/s (2218–2289)** | 867.8 MB/s (769–909) | +156.8% | **3176.2 MB/s (2918–3463)** | 1395.6 MB/s (1175–1538) | +127.6% | 4.16 / 9.66 ms |
| `vless-reality-vision` | **1583.6 MB/s (1315–1734)** | 831.5 MB/s (784–842) | +90.5% | **2811.3 MB/s (2636–2931)** | 1339.8 MB/s (1274–1464) | +109.8% | 5.56 / 24.42 ms |
| `trojan-tls` | **2034.2 MB/s (1992–2134)** | 935.1 MB/s (898–971) | +117.5% | **3073.9 MB/s (2881–3285)** | 1550.8 MB/s (1245–1609) | +98.2% | 5.04 / 7.87 ms |
| `hysteria2` | **704.2 MB/s (649–718)** | 525.8 MB/s (511–628) | +33.9% | **670.3 MB/s (652–680)** | 482.1 MB/s (415–496) | +39.0% | 2.68 / 3.88 ms |
| `snell-v6` | **1934.7 MB/s (1832–2013)** | 560.0 MB/s (537–659) | +245.5% | **2913.7 MB/s (2866–2999)** | 1091.0 MB/s (1007–1123) | +167.1% | 2.16 / 3.81 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2717.8 MB/s (2670–2888) | 1137.5 MB/s (1114–1370) | +138.9% | 3197.6 MB/s (3076–3385) | 2364.9 MB/s (2292–2434) | +35.2% |
| `ss-chacha20` | 1368.6 MB/s (1297–1408) | 925.4 MB/s (767–946) | +47.9% | 1853.6 MB/s (1722–1997) | 1775.7 MB/s (1716–1836) | +4.4% |
| `ss-2022` | 2613.0 MB/s (2164–2680) | 1514.0 MB/s (1488–1598) | +72.6% | 3557.3 MB/s (3121–3665) | 3004.5 MB/s (2835–3041) | +18.4% |
| `ss-2022-multi` | 2539.1 MB/s (2167–2623) | - | - | 3211.7 MB/s (3164–3348) | - | - |
| `vless-plain` | 3441.9 MB/s (2822–3577) | 3419.6 MB/s (2904–3753) | +0.7% | 4419.8 MB/s (4191–4725) | 4777.8 MB/s (4711–4875) | -7.5% |
| `vless-tls-vision` | 2228.4 MB/s (2218–2289) | 1692.8 MB/s (1557–1788) | +31.6% | 3176.2 MB/s (2918–3463) | 2869.0 MB/s (2785–2925) | +10.7% |
| `vless-reality-vision` | 1583.6 MB/s (1315–1734) | - | - | 2811.3 MB/s (2636–2931) | - | - |
| `trojan-tls` | 2034.2 MB/s (1992–2134) | 1866.8 MB/s (1846–1889) | +9.0% | 3073.9 MB/s (2881–3285) | 2831.7 MB/s (2685–2959) | +8.6% |
| `hysteria2` | 704.2 MB/s (649–718) | 621.8 MB/s (575–633) | +13.3% | 670.3 MB/s (652–680) | 672.9 MB/s (647–703) | -0.4% |
| `snell-v6` | 1934.7 MB/s (1832–2013) | 1268.2 MB/s (1123–1338) | +52.6% | 2913.7 MB/s (2866–2999) | 2443.2 MB/s (2202–2486) | +19.3% |
