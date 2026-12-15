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
| `ss-aes256` | **1462.3 MB/s (1280–1519)** | 383.1 MB/s (357–427) | +281.7% | **1891.1 MB/s (1796–1910)** | 818.8 MB/s (789–864) | +131.0% | 5.20 / 6.24 ms |
| `ss-chacha20` | **996.0 MB/s (834–1035)** | 406.5 MB/s (360–414) | +145.0% | **1230.7 MB/s (989–1295)** | 711.1 MB/s (669–720) | +73.1% | 5.01 / 6.11 ms |
| `ss-2022` | **1498.7 MB/s (1316–1582)** | 843.9 MB/s (757–853) | +77.6% | **1877.9 MB/s (1737–2006)** | 1097.7 MB/s (1057–1186) | +71.1% | 5.71 / 7.66 ms |
| `ss-2022-multi` | **1319.5 MB/s (1288–1513)** | 874.4 MB/s (852–963) | +50.9% | **1836.9 MB/s (1509–2042)** | 1240.4 MB/s (1165–1362) | +48.1% | 3.63 / 5.44 ms |
| `vless-plain` | **2970.7 MB/s (2844–3417)** | 2025.1 MB/s (1936–2121) | +46.7% | **3835.8 MB/s (3403–4026)** | 2651.4 MB/s (2513–2907) | +44.7% | 4.01 / 4.71 ms |
| `vless-tls-vision` | **1184.1 MB/s (1099–1202)** | 507.8 MB/s (478–513) | +133.2% | **1718.6 MB/s (1597–1763)** | 781.6 MB/s (746–832) | +119.9% | 9.63 / 13.73 ms |
| `vless-reality-vision` | **995.7 MB/s (744–1015)** | 518.0 MB/s (488–535) | +92.2% | **1558.3 MB/s (1368–1594)** | 816.9 MB/s (733–846) | +90.7% | 10.00 / 41.72 ms |
| `trojan-tls` | **1066.3 MB/s (1021–1179)** | 568.9 MB/s (513–660) | +87.4% | **1669.7 MB/s (1580–1726)** | 906.9 MB/s (881–916) | +84.1% | 5.42 / 14.97 ms |
| `hysteria2` | **312.5 MB/s (302–330)** | 260.3 MB/s (251–268) | +20.1% | **322.2 MB/s (322–334)** | 258.8 MB/s (253–269) | +24.5% | 5.17 / 5.76 ms |
| `snell-v6` | **531.9 MB/s (424–623)** | 342.3 MB/s (320–373) | +55.4% | **1069.7 MB/s (943–1098)** | 678.4 MB/s (650–697) | +57.7% | 5.77 / 7.66 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1462.3 MB/s (1280–1519) | 563.4 MB/s (553–762) | +159.6% | 1891.1 MB/s (1796–1910) | 1169.3 MB/s (1072–1300) | +61.7% |
| `ss-chacha20` | 996.0 MB/s (834–1035) | 512.5 MB/s (464–669) | +94.3% | 1230.7 MB/s (989–1295) | 1047.8 MB/s (1036–1093) | +17.5% |
| `ss-2022` | 1498.7 MB/s (1316–1582) | 891.8 MB/s (729–1042) | +68.0% | 1877.9 MB/s (1737–2006) | 1422.8 MB/s (1390–1475) | +32.0% |
| `ss-2022-multi` | 1319.5 MB/s (1288–1513) | - | - | 1836.9 MB/s (1509–2042) | - | - |
| `vless-plain` | 2970.7 MB/s (2844–3417) | 2099.0 MB/s (1854–2155) | +41.5% | 3835.8 MB/s (3403–4026) | 3228.2 MB/s (3035–3403) | +18.8% |
| `vless-tls-vision` | 1184.1 MB/s (1099–1202) | 732.8 MB/s (653–982) | +61.6% | 1718.6 MB/s (1597–1763) | 1411.5 MB/s (1314–1437) | +21.8% |
| `vless-reality-vision` | 995.7 MB/s (744–1015) | - | - | 1558.3 MB/s (1368–1594) | - | - |
| `trojan-tls` | 1066.3 MB/s (1021–1179) | 935.4 MB/s (895–1019) | +14.0% | 1669.7 MB/s (1580–1726) | 1438.9 MB/s (1373–1443) | +16.0% |
| `hysteria2` | 312.5 MB/s (302–330) | 249.1 MB/s (224–258) | +25.5% | 322.2 MB/s (322–334) | 299.7 MB/s (294–308) | +7.5% |
| `snell-v6` | 531.9 MB/s (424–623) | 477.5 MB/s (398–607) | +11.4% | 1069.7 MB/s (943–1098) | 853.1 MB/s (837–927) | +25.4% |
