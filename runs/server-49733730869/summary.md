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
| `ss-aes256` | **1497.8 MB/s (1308–1621)** | 431.0 MB/s (391–450) | +247.6% | **1803.5 MB/s (1427–2033)** | 821.3 MB/s (727–838) | +119.6% | 4.51 / 5.55 ms |
| `ss-chacha20` | **958.6 MB/s (953–968)** | 432.1 MB/s (419–546) | +121.8% | **1107.6 MB/s (1087–1253)** | 726.1 MB/s (689–746) | +52.5% | 4.21 / 6.36 ms |
| `ss-2022` | **1430.6 MB/s (1128–1493)** | 877.4 MB/s (856–953) | +63.0% | **1867.0 MB/s (1748–1971)** | 1291.1 MB/s (1218–1394) | +44.6% | 4.94 / 4.33 ms |
| `ss-2022-multi` | **1457.6 MB/s (1233–1591)** | 927.3 MB/s (897–1053) | +57.2% | **1882.2 MB/s (1537–1990)** | 1249.8 MB/s (1243–1367) | +50.6% | 4.37 / 5.48 ms |
| `vless-plain` | **2900.8 MB/s (2700–2966)** | 2087.8 MB/s (1965–2163) | +38.9% | **3725.4 MB/s (3484–3889)** | 2899.2 MB/s (2646–2981) | +28.5% | 5.14 / 8.37 ms |
| `vless-tls-vision` | **1250.5 MB/s (1176–1303)** | 502.3 MB/s (494–592) | +148.9% | **1787.0 MB/s (1550–1898)** | 851.4 MB/s (813–876) | +109.9% | 7.51 / 19.08 ms |
| `vless-reality-vision` | **854.3 MB/s (759–1038)** | 511.5 MB/s (469–534) | +67.0% | **1642.4 MB/s (1572–1696)** | 834.2 MB/s (807–872) | +96.9% | 9.58 / 35.86 ms |
| `trojan-tls` | **1452.8 MB/s (1303–1505)** | 572.2 MB/s (518–680) | +153.9% | **2031.8 MB/s (1957–2123)** | 915.1 MB/s (899–958) | +122.0% | 7.20 / 20.98 ms |
| `hysteria2` | **359.9 MB/s (332–395)** | 283.2 MB/s (279–290) | +27.1% | **374.5 MB/s (351–390)** | 266.4 MB/s (253–285) | +40.6% | 4.49 / 5.37 ms |
| `snell-v6` | **1371.3 MB/s (1016–1398)** | 346.5 MB/s (318–447) | +295.7% | **1800.0 MB/s (1537–1811)** | 555.0 MB/s (526–715) | +224.3% | 5.19 / 8.80 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1497.8 MB/s (1308–1621) | 522.9 MB/s (508–766) | +186.4% | 1803.5 MB/s (1427–2033) | 1164.6 MB/s (1153–1304) | +54.9% |
| `ss-chacha20` | 958.6 MB/s (953–968) | 563.8 MB/s (479–644) | +70.0% | 1107.6 MB/s (1087–1253) | 1070.8 MB/s (996–1124) | +3.4% |
| `ss-2022` | 1430.6 MB/s (1128–1493) | 801.6 MB/s (726–944) | +78.5% | 1867.0 MB/s (1748–1971) | 1552.0 MB/s (1495–1617) | +20.3% |
| `ss-2022-multi` | 1457.6 MB/s (1233–1591) | - | - | 1882.2 MB/s (1537–1990) | - | - |
| `vless-plain` | 2900.8 MB/s (2700–2966) | 2163.2 MB/s (1722–2216) | +34.1% | 3725.4 MB/s (3484–3889) | 3307.1 MB/s (3159–3414) | +12.6% |
| `vless-tls-vision` | 1250.5 MB/s (1176–1303) | 1013.0 MB/s (952–1069) | +23.4% | 1787.0 MB/s (1550–1898) | 1518.1 MB/s (1358–1551) | +17.7% |
| `vless-reality-vision` | 854.3 MB/s (759–1038) | - | - | 1642.4 MB/s (1572–1696) | - | - |
| `trojan-tls` | 1452.8 MB/s (1303–1505) | 1006.5 MB/s (775–1085) | +44.3% | 2031.8 MB/s (1957–2123) | 1550.7 MB/s (1519–1586) | +31.0% |
| `hysteria2` | 359.9 MB/s (332–395) | 243.6 MB/s (236–261) | +47.7% | 374.5 MB/s (351–390) | 305.5 MB/s (295–312) | +22.6% |
| `snell-v6` | 1371.3 MB/s (1016–1398) | 872.3 MB/s (627–890) | +57.2% | 1800.0 MB/s (1537–1811) | 1328.2 MB/s (1194–1342) | +35.5% |

### 4. Client Swap (`honk` client → `honk` server vs `concord` client → `honk` server)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `concord`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1497.8 MB/s (1308–1621) | 810.5 MB/s (808–853) | +84.8% | 1803.5 MB/s (1427–2033) | 1485.1 MB/s (1450–1505) | +21.4% | 4.51 / 5.20 ms |
| `ss-chacha20` | 958.6 MB/s (953–968) | 728.6 MB/s (703–760) | +31.6% | 1107.6 MB/s (1087–1253) | 1136.7 MB/s (1073–1195) | -2.6% | 4.21 / 4.68 ms |
| `ss-2022` | 1430.6 MB/s (1128–1493) | 1241.4 MB/s (1118–1277) | +15.2% | 1867.0 MB/s (1748–1971) | 1641.2 MB/s (1619–1764) | +13.8% | 4.94 / 4.60 ms |
| `ss-2022-multi` | 1457.6 MB/s (1233–1591) | 1037.1 MB/s (1020–1077) | +40.5% | 1882.2 MB/s (1537–1990) | 1659.1 MB/s (1599–1679) | +13.5% | 4.37 / 3.59 ms |
| `vless-plain` | 2900.8 MB/s (2700–2966) | 1714.1 MB/s (1702–1747) | +69.2% | 3725.4 MB/s (3484–3889) | 2648.7 MB/s (2474–2765) | +40.7% | 5.14 / 4.26 ms |
| `vless-tls-vision` | 1250.5 MB/s (1176–1303) | 815.3 MB/s (770–914) | +53.4% | 1787.0 MB/s (1550–1898) | 1415.6 MB/s (1365–1431) | +26.2% | 7.51 / 10.14 ms |
| `vless-reality-vision` | 854.3 MB/s (759–1038) | - | - | 1642.4 MB/s (1572–1696) | - | - | 9.58 / - ms |
| `trojan-tls` | 1452.8 MB/s (1303–1505) | 1004.7 MB/s (990–1054) | +44.6% | 2031.8 MB/s (1957–2123) | 1609.9 MB/s (1521–1619) | +26.2% | 7.20 / 8.12 ms |
| `hysteria2` | 359.9 MB/s (332–395) | 376.5 MB/s (353–390) | -4.4% | 374.5 MB/s (351–390) | 378.4 MB/s (373–386) | -1.0% | 4.49 / 4.21 ms |
| `snell-v6` | 1371.3 MB/s (1016–1398) | 851.1 MB/s (780–863) | +61.1% | 1800.0 MB/s (1537–1811) | 1382.4 MB/s (1360–1412) | +30.2% | 5.19 / 5.02 ms |

### 5. Client Swap (`honk` client → `honk` server vs `sing-box` client → `honk` server)

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sing-box`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1497.8 MB/s (1308–1621) | 523.2 MB/s (493–627) | +186.3% | 1803.5 MB/s (1427–2033) | 1042.1 MB/s (969–1139) | +73.1% | 4.51 / 6.24 ms |
| `ss-chacha20` | 958.6 MB/s (953–968) | 470.2 MB/s (418–517) | +103.9% | 1107.6 MB/s (1087–1253) | 863.9 MB/s (816–901) | +28.2% | 4.21 / 4.99 ms |
| `ss-2022` | 1430.6 MB/s (1128–1493) | 970.3 MB/s (936–1139) | +47.4% | 1867.0 MB/s (1748–1971) | 1472.8 MB/s (1454–1538) | +26.8% | 4.94 / 6.16 ms |
| `ss-2022-multi` | 1457.6 MB/s (1233–1591) | 1050.6 MB/s (957–1147) | +38.7% | 1882.2 MB/s (1537–1990) | 1457.1 MB/s (1389–1504) | +29.2% | 4.37 / 5.09 ms |
| `vless-plain` | 2900.8 MB/s (2700–2966) | 3240.5 MB/s (3117–3438) | -10.5% | 3725.4 MB/s (3484–3889) | 3593.4 MB/s (2892–3649) | +3.7% | 5.14 / 6.99 ms |
| `vless-tls-vision` | 1250.5 MB/s (1176–1303) | 498.0 MB/s (474–567) | +151.1% | 1787.0 MB/s (1550–1898) | 895.7 MB/s (799–991) | +99.5% | 7.51 / 18.26 ms |
| `vless-reality-vision` | 854.3 MB/s (759–1038) | - | - | 1642.4 MB/s (1572–1696) | - | - | 9.58 / - ms |
| `trojan-tls` | 1452.8 MB/s (1303–1505) | 548.2 MB/s (512–612) | +165.0% | 2031.8 MB/s (1957–2123) | 1098.0 MB/s (1035–1178) | +85.0% | 7.20 / 12.48 ms |
| `hysteria2` | 359.9 MB/s (332–395) | 278.4 MB/s (266–298) | +29.3% | 374.5 MB/s (351–390) | 252.5 MB/s (247–259) | +48.3% | 4.49 / 5.39 ms |
| `snell-v6` | 1371.3 MB/s (1016–1398) | 525.5 MB/s (418–534) | +161.0% | 1800.0 MB/s (1537–1811) | 955.9 MB/s (897–965) | +88.3% | 5.19 / 6.22 ms |
