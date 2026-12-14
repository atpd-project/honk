## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `AMD EPYC 7763 64-Core Processor` (4 vCPU, 15.6 GiB RAM, Linux/x86_64) | **Tier**: `fast`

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
| `ss-aes256` | **1353.2 MB/s (1294–1498)** | 408.0 MB/s (372–421) | +231.7% | **1722.3 MB/s (1511–1765)** | 791.8 MB/s (749–831) | +117.5% | 4.25 / 6.38 ms |
| `ss-chacha20` | **952.2 MB/s (779–1014)** | 406.3 MB/s (368–422) | +134.4% | **1219.4 MB/s (1160–1263)** | 703.2 MB/s (637–734) | +73.4% | 5.28 / 5.32 ms |
| `ss-2022` | **1164.4 MB/s (1022–1289)** | 931.9 MB/s (843–1065) | +24.9% | **1368.3 MB/s (1334–1500)** | 1297.5 MB/s (1199–1352) | +5.5% | 6.07 / 7.86 ms |
| `ss-2022-multi` | **1304.2 MB/s (1080–1373)** | 900.4 MB/s (895–1123) | +44.8% | **1719.7 MB/s (1588–1804)** | 1321.3 MB/s (1278–1344) | +30.2% | 6.25 / 8.45 ms |
| `vless-plain` | **3195.6 MB/s (3063–3463)** | 2048.7 MB/s (1754–2110) | +56.0% | **3890.7 MB/s (3607–4081)** | 2796.3 MB/s (2720–2906) | +39.1% | 5.49 / 5.70 ms |
| `vless-tls-vision` | **871.5 MB/s (753–1276)** | 500.3 MB/s (487–519) | +74.2% | **1506.5 MB/s (1383–1597)** | 835.3 MB/s (818–841) | +80.3% | 8.51 / 15.35 ms |
| `vless-reality-vision` | **1002.6 MB/s (763–1042)** | 506.7 MB/s (463–526) | +97.9% | **1525.5 MB/s (1449–1590)** | 776.2 MB/s (757–818) | +96.5% | 16.46 / 35.94 ms |
| `trojan-tls` | **718.9 MB/s (693–1022)** | 504.5 MB/s (490–528) | +42.5% | **1544.5 MB/s (1352–1551)** | 888.9 MB/s (819–896) | +73.7% | 6.53 / 14.67 ms |
| `hysteria2` | **264.1 MB/s (245–266)** | 261.7 MB/s (216–288) | +0.9% | **294.0 MB/s (293–302)** | 260.3 MB/s (249–269) | +12.9% | 5.54 / 6.15 ms |
| `snell-v6` | **540.4 MB/s (420–544)** | 366.4 MB/s (299–403) | +47.5% | **1031.6 MB/s (970–1044)** | 679.2 MB/s (625–715) | +51.9% | 4.83 / 8.80 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1353.2 MB/s (1294–1498) | 695.6 MB/s (646–756) | +94.5% | 1722.3 MB/s (1511–1765) | 1181.3 MB/s (1067–1220) | +45.8% |
| `ss-chacha20` | 952.2 MB/s (779–1014) | 532.0 MB/s (471–661) | +79.0% | 1219.4 MB/s (1160–1263) | 1034.3 MB/s (1010–1118) | +17.9% |
| `ss-2022` | 1164.4 MB/s (1022–1289) | 824.1 MB/s (702–928) | +41.3% | 1368.3 MB/s (1334–1500) | 1316.4 MB/s (1258–1343) | +3.9% |
| `ss-2022-multi` | 1304.2 MB/s (1080–1373) | - | - | 1719.7 MB/s (1588–1804) | - | - |
| `vless-plain` | 3195.6 MB/s (3063–3463) | 1978.7 MB/s (1781–2101) | +61.5% | 3890.7 MB/s (3607–4081) | 3096.6 MB/s (2679–3180) | +25.6% |
| `vless-tls-vision` | 871.5 MB/s (753–1276) | 707.8 MB/s (693–744) | +23.1% | 1506.5 MB/s (1383–1597) | 1386.1 MB/s (1371–1423) | +8.7% |
| `vless-reality-vision` | 1002.6 MB/s (763–1042) | - | - | 1525.5 MB/s (1449–1590) | - | - |
| `trojan-tls` | 718.9 MB/s (693–1022) | 952.8 MB/s (749–1034) | -24.6% | 1544.5 MB/s (1352–1551) | 1365.4 MB/s (1331–1408) | +13.1% |
| `hysteria2` | 264.1 MB/s (245–266) | 243.7 MB/s (237–250) | +8.4% | 294.0 MB/s (293–302) | 258.5 MB/s (241–274) | +13.7% |
| `snell-v6` | 540.4 MB/s (420–544) | 506.0 MB/s (477–622) | +6.8% | 1031.6 MB/s (970–1044) | 889.9 MB/s (834–897) | +15.9% |
