## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `AMD EPYC 9V74 80-Core Processor` (4 vCPU, 15.6 GiB RAM, Linux/x86_64) | **Tier**: `fast`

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
| `ss-aes256` | **1979.9 MB/s (1868–2119)** | 588.0 MB/s (547–600) | +236.7% | **2450.5 MB/s (2425–2667)** | 1059.3 MB/s (969–1160) | +131.3% | 3.13 / 5.48 ms |
| `ss-chacha20` | **1202.8 MB/s (1190–1259)** | 560.8 MB/s (503–564) | +114.5% | **1507.6 MB/s (1359–1549)** | 970.0 MB/s (845–1018) | +55.4% | 3.93 / 5.78 ms |
| `ss-2022` | **1827.8 MB/s (1649–2017)** | 1260.4 MB/s (1085–1278) | +45.0% | **2632.2 MB/s (1954–2744)** | 1637.1 MB/s (1624–1814) | +60.8% | 4.31 / 3.83 ms |
| `ss-2022-multi` | **1755.6 MB/s (1530–2028)** | 1121.6 MB/s (1068–1167) | +56.5% | **2718.3 MB/s (2466–2813)** | 1718.3 MB/s (1671–1818) | +58.2% | 3.41 / 6.07 ms |
| `vless-plain` | **4190.7 MB/s (4019–4557)** | 2756.7 MB/s (2584–2830) | +52.0% | **4846.4 MB/s (4548–4921)** | 3305.7 MB/s (3179–3800) | +46.6% | 3.60 / 3.93 ms |
| `vless-tls-vision` | **1530.1 MB/s (1482–1939)** | 710.1 MB/s (670–728) | +115.5% | **2377.7 MB/s (2336–2402)** | 1074.3 MB/s (947–1146) | +121.3% | 6.04 / 6.01 ms |
| `vless-reality-vision` | **1155.6 MB/s (1027–1273)** | 692.8 MB/s (657–753) | +66.8% | **2173.7 MB/s (2009–2248)** | 1041.5 MB/s (974–1102) | +108.7% | 7.37 / 29.37 ms |
| `trojan-tls` | **1512.5 MB/s (1440–1711)** | 738.7 MB/s (729–760) | +104.8% | **2306.3 MB/s (2176–2354)** | 1205.0 MB/s (1160–1242) | +91.4% | 7.33 / 13.60 ms |
| `hysteria2` | **515.7 MB/s (494–543)** | 376.6 MB/s (368–392) | +36.9% | **497.4 MB/s (487–507)** | 377.1 MB/s (359–400) | +31.9% | 3.63 / 4.56 ms |
| `snell-v6` | **714.5 MB/s (634–769)** | 500.9 MB/s (454–510) | +42.6% | **1491.2 MB/s (1390–1550)** | 881.7 MB/s (835–915) | +69.1% | 4.00 / 5.44 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 1979.9 MB/s (1868–2119) | 982.8 MB/s (926–1074) | +101.5% | 2450.5 MB/s (2425–2667) | 1973.1 MB/s (1917–2109) | +24.2% |
| `ss-chacha20` | 1202.8 MB/s (1190–1259) | 613.0 MB/s (602–699) | +96.2% | 1507.6 MB/s (1359–1549) | 1362.0 MB/s (1339–1386) | +10.7% |
| `ss-2022` | 1827.8 MB/s (1649–2017) | 1277.6 MB/s (1156–1290) | +43.1% | 2632.2 MB/s (1954–2744) | 2262.5 MB/s (2128–2352) | +16.3% |
| `ss-2022-multi` | 1755.6 MB/s (1530–2028) | - | - | 2718.3 MB/s (2466–2813) | - | - |
| `vless-plain` | 4190.7 MB/s (4019–4557) | 2714.1 MB/s (1969–3088) | +54.4% | 4846.4 MB/s (4548–4921) | 4264.3 MB/s (4127–4379) | +13.7% |
| `vless-tls-vision` | 1530.1 MB/s (1482–1939) | 1381.8 MB/s (1287–1540) | +10.7% | 2377.7 MB/s (2336–2402) | 2200.4 MB/s (2080–2274) | +8.1% |
| `vless-reality-vision` | 1155.6 MB/s (1027–1273) | - | - | 2173.7 MB/s (2009–2248) | - | - |
| `trojan-tls` | 1512.5 MB/s (1440–1711) | 1265.0 MB/s (1205–1376) | +19.6% | 2306.3 MB/s (2176–2354) | 2137.2 MB/s (2097–2241) | +7.9% |
| `hysteria2` | 515.7 MB/s (494–543) | 425.2 MB/s (411–455) | +21.3% | 497.4 MB/s (487–507) | 496.1 MB/s (493–506) | +0.3% |
| `snell-v6` | 714.5 MB/s (634–769) | 623.0 MB/s (601–660) | +14.7% | 1491.2 MB/s (1390–1550) | 1338.6 MB/s (1179–1364) | +11.4% |
