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
| `ss-aes256` | **1382.1 MB/s (1085–1411)** | 436.8 MB/s (360–488) | +216.4% | **1727.2 MB/s (1648–1896)** | 800.8 MB/s (776–824) | +115.7% | 6.17 / 7.51 ms |
| `ss-chacha20` | **926.7 MB/s (844–928)** | 419.2 MB/s (409–522) | +121.1% | **1259.7 MB/s (1201–1302)** | 712.7 MB/s (673–752) | +76.8% | 4.63 / 5.81 ms |
| `ss-2022` | **1409.6 MB/s (1327–1558)** | 932.4 MB/s (885–955) | +51.2% | **1777.8 MB/s (1555–1857)** | 1342.6 MB/s (1291–1388) | +32.4% | 6.05 / 6.08 ms |
| `ss-2022-multi` | **1282.9 MB/s (1074–1322)** | 910.3 MB/s (891–1002) | +40.9% | **1797.0 MB/s (1718–1947)** | 1338.1 MB/s (1266–1456) | +34.3% | 4.70 / 6.46 ms |
| `vless-plain` | **3110.6 MB/s (2883–3268)** | 2017.3 MB/s (1835–2102) | +54.2% | **3860.7 MB/s (3801–4102)** | 2841.9 MB/s (2287–2927) | +35.9% | 4.94 / 6.04 ms |
| `vless-tls-vision` | **1038.4 MB/s (1012–1056)** | 482.9 MB/s (470–555) | +115.0% | **1500.1 MB/s (1465–1588)** | 840.2 MB/s (747–897) | +78.5% | 9.19 / 18.21 ms |
| `vless-reality-vision` | **946.0 MB/s (675–1011)** | 505.8 MB/s (464–616) | +87.0% | **1513.8 MB/s (1424–1542)** | 819.6 MB/s (767–833) | +84.7% | 17.31 / 36.51 ms |
| `trojan-tls` | **749.2 MB/s (648–1074)** | 527.2 MB/s (507–572) | +42.1% | **1518.2 MB/s (1498–1606)** | 879.2 MB/s (839–957) | +72.7% | 7.50 / 15.57 ms |
| `hysteria2` | **262.9 MB/s (248–271)** | 263.0 MB/s (252–270) | -0.0% | **292.7 MB/s (291–297)** | 269.6 MB/s (250–277) | +8.6% | 5.44 / 5.32 ms |
| `snell-v6` | **424.8 MB/s (421–545)** | 372.3 MB/s (321–425) | +14.1% | **1029.3 MB/s (972–1066)** | 655.9 MB/s (654–703) | +56.9% | 7.44 / 7.10 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1382.1 MB/s (1085–1411) | 558.5 MB/s (506–779) | +147.5% | 1727.2 MB/s (1648–1896) | 1207.8 MB/s (1162–1258) | +43.0% |
| `ss-chacha20` | 926.7 MB/s (844–928) | 512.3 MB/s (468–607) | +80.9% | 1259.7 MB/s (1201–1302) | 1006.1 MB/s (993–1007) | +25.2% |
| `ss-2022` | 1409.6 MB/s (1327–1558) | 739.2 MB/s (721–828) | +90.7% | 1777.8 MB/s (1555–1857) | 1329.3 MB/s (1212–1356) | +33.7% |
| `ss-2022-multi` | 1282.9 MB/s (1074–1322) | - | - | 1797.0 MB/s (1718–1947) | - | - |
| `vless-plain` | 3110.6 MB/s (2883–3268) | 1755.0 MB/s (1597–2540) | +77.2% | 3860.7 MB/s (3801–4102) | 3141.8 MB/s (3051–3427) | +22.9% |
| `vless-tls-vision` | 1038.4 MB/s (1012–1056) | 807.9 MB/s (726–1001) | +28.5% | 1500.1 MB/s (1465–1588) | 1420.1 MB/s (1381–1493) | +5.6% |
| `vless-reality-vision` | 946.0 MB/s (675–1011) | - | - | 1513.8 MB/s (1424–1542) | - | - |
| `trojan-tls` | 749.2 MB/s (648–1074) | 735.4 MB/s (703–798) | +1.9% | 1518.2 MB/s (1498–1606) | 1383.3 MB/s (1359–1457) | +9.7% |
| `hysteria2` | 262.9 MB/s (248–271) | 254.3 MB/s (236–264) | +3.4% | 292.7 MB/s (291–297) | 308.6 MB/s (288–317) | -5.1% |
| `snell-v6` | 424.8 MB/s (421–545) | 486.3 MB/s (406–499) | -12.6% | 1029.3 MB/s (972–1066) | 866.9 MB/s (853–879) | +18.7% |
