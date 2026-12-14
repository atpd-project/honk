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
| `ss-aes256` | **1281.3 MB/s (1169–1400)** | 427.5 MB/s (397–500) | +199.7% | **1752.1 MB/s (1559–1775)** | 805.3 MB/s (730–848) | +117.6% | 6.45 / 7.11 ms |
| `ss-chacha20` | **906.7 MB/s (803–938)** | 423.6 MB/s (387–435) | +114.1% | **1309.1 MB/s (1293–1316)** | 681.8 MB/s (659–722) | +92.0% | 4.18 / 6.00 ms |
| `ss-2022` | **1301.1 MB/s (1049–1528)** | 936.8 MB/s (893–951) | +38.9% | **1864.0 MB/s (1837–1893)** | 1353.3 MB/s (1219–1361) | +37.7% | 4.89 / 7.28 ms |
| `ss-2022-multi` | **1565.1 MB/s (1427–1585)** | 922.1 MB/s (897–1078) | +69.7% | **1813.0 MB/s (1749–1945)** | 1307.3 MB/s (1268–1353) | +38.7% | 4.63 / 6.26 ms |
| `vless-plain` | **3051.9 MB/s (2871–3501)** | 1998.2 MB/s (1947–2248) | +52.7% | **3913.1 MB/s (3818–3935)** | 2774.1 MB/s (2421–3155) | +41.1% | 4.39 / 5.93 ms |
| `vless-tls-vision` | **992.9 MB/s (722–1029)** | 537.4 MB/s (493–561) | +84.8% | **1558.2 MB/s (1488–1590)** | 833.6 MB/s (811–847) | +86.9% | 8.83 / 21.89 ms |
| `vless-reality-vision` | **693.4 MB/s (684–1045)** | 567.4 MB/s (459–635) | +22.2% | **1572.0 MB/s (1158–1614)** | 813.5 MB/s (801–876) | +93.2% | 9.64 / 33.87 ms |
| `trojan-tls` | **981.7 MB/s (642–1018)** | 575.5 MB/s (483–588) | +70.6% | **1584.2 MB/s (1480–1631)** | 912.2 MB/s (857–927) | +73.7% | 7.12 / 19.15 ms |
| `hysteria2` | **276.9 MB/s (261–279)** | 272.5 MB/s (252–282) | +1.6% | **296.7 MB/s (292–309)** | 209.8 MB/s (203–236) | +41.4% | 4.74 / 6.05 ms |
| `snell-v6` | **638.1 MB/s (635–646)** | 383.4 MB/s (365–407) | +66.5% | **1074.9 MB/s (1038–1154)** | 706.7 MB/s (690–746) | +52.1% | 6.40 / 5.40 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1281.3 MB/s (1169–1400) | 553.0 MB/s (486–756) | +131.7% | 1752.1 MB/s (1559–1775) | 1226.0 MB/s (1200–1320) | +42.9% |
| `ss-chacha20` | 906.7 MB/s (803–938) | 476.7 MB/s (471–677) | +90.2% | 1309.1 MB/s (1293–1316) | 1092.8 MB/s (1057–1144) | +19.8% |
| `ss-2022` | 1301.1 MB/s (1049–1528) | 839.2 MB/s (759–864) | +55.0% | 1864.0 MB/s (1837–1893) | 1313.8 MB/s (1278–1451) | +41.9% |
| `ss-2022-multi` | 1565.1 MB/s (1427–1585) | - | - | 1813.0 MB/s (1749–1945) | - | - |
| `vless-plain` | 3051.9 MB/s (2871–3501) | 2115.6 MB/s (1909–2117) | +44.3% | 3913.1 MB/s (3818–3935) | 3300.2 MB/s (3166–3396) | +18.6% |
| `vless-tls-vision` | 992.9 MB/s (722–1029) | 771.3 MB/s (742–846) | +28.7% | 1558.2 MB/s (1488–1590) | 1435.0 MB/s (1397–1465) | +8.6% |
| `vless-reality-vision` | 693.4 MB/s (684–1045) | - | - | 1572.0 MB/s (1158–1614) | - | - |
| `trojan-tls` | 981.7 MB/s (642–1018) | 745.9 MB/s (723–979) | +31.6% | 1584.2 MB/s (1480–1631) | 1406.5 MB/s (1349–1461) | +12.6% |
| `hysteria2` | 276.9 MB/s (261–279) | 254.1 MB/s (245–269) | +9.0% | 296.7 MB/s (292–309) | 309.0 MB/s (302–317) | -4.0% |
| `snell-v6` | 638.1 MB/s (635–646) | 497.5 MB/s (458–635) | +28.3% | 1074.9 MB/s (1038–1154) | 905.1 MB/s (857–932) | +18.8% |
