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
| `ss-aes256` | **2810.5 MB/s (2697–3146)** | 802.4 MB/s (762–822) | +250.3% | **3295.6 MB/s (3044–3690)** | 1386.1 MB/s (1250–1503) | +137.8% | 2.86 / 3.16 ms |
| `ss-chacha20` | **1539.4 MB/s (1353–1580)** | 640.2 MB/s (622–643) | +140.4% | **1940.3 MB/s (1878–2091)** | 1192.5 MB/s (1117–1245) | +62.7% | 3.09 / 3.36 ms |
| `ss-2022` | **2829.5 MB/s (2727–2939)** | 1437.5 MB/s (1305–1500) | +96.8% | **3496.5 MB/s (3452–3803)** | 2028.3 MB/s (1900–2138) | +72.4% | 2.64 / 3.74 ms |
| `ss-2022-multi` | **2467.3 MB/s (2383–2875)** | 1431.9 MB/s (1323–1619) | +72.3% | **3674.0 MB/s (3519–3778)** | 2141.6 MB/s (2038–2228) | +71.6% | 2.37 / 3.62 ms |
| `vless-plain` | **4975.9 MB/s (4847–5467)** | 3290.2 MB/s (2967–3339) | +51.2% | **6136.9 MB/s (5963–6285)** | 4273.6 MB/s (3741–4492) | +43.6% | 2.26 / 3.40 ms |
| `vless-tls-vision` | **1426.8 MB/s (1381–1516)** | 853.9 MB/s (810–927) | +67.1% | **2927.3 MB/s (2573–2977)** | 1467.4 MB/s (1368–1521) | +99.5% | 3.37 / 12.19 ms |
| `vless-reality-vision` | **1423.5 MB/s (1359–1695)** | 939.0 MB/s (862–956) | +51.6% | **2885.4 MB/s (2767–2999)** | 1332.8 MB/s (1269–1403) | +116.5% | 6.50 / 30.22 ms |
| `trojan-tls` | **1455.4 MB/s (1397–1474)** | 931.6 MB/s (900–1101) | +56.2% | **2896.4 MB/s (2845–3072)** | 1480.0 MB/s (1401–1591) | +95.7% | 5.02 / 7.25 ms |
| `hysteria2` | **605.3 MB/s (580–694)** | 489.4 MB/s (474–552) | +23.7% | **671.5 MB/s (653–720)** | 476.6 MB/s (456–492) | +40.9% | 3.34 / 3.75 ms |
| `snell-v6` | **963.7 MB/s (956–1054)** | 598.2 MB/s (544–652) | +61.1% | **1874.7 MB/s (1755–1971)** | 1073.0 MB/s (993–1112) | +74.7% | 3.66 / 3.92 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2810.5 MB/s (2697–3146) | 1328.1 MB/s (1095–1336) | +111.6% | 3295.6 MB/s (3044–3690) | 2375.7 MB/s (2297–2547) | +38.7% |
| `ss-chacha20` | 1539.4 MB/s (1353–1580) | 912.4 MB/s (889–915) | +68.7% | 1940.3 MB/s (1878–2091) | 1669.6 MB/s (1557–1741) | +16.2% |
| `ss-2022` | 2829.5 MB/s (2727–2939) | 1632.7 MB/s (1512–1831) | +73.3% | 3496.5 MB/s (3452–3803) | 2806.6 MB/s (2397–3022) | +24.6% |
| `ss-2022-multi` | 2467.3 MB/s (2383–2875) | - | - | 3674.0 MB/s (3519–3778) | - | - |
| `vless-plain` | 4975.9 MB/s (4847–5467) | 3092.8 MB/s (2571–3138) | +60.9% | 6136.9 MB/s (5963–6285) | 4536.7 MB/s (4437–4911) | +35.3% |
| `vless-tls-vision` | 1426.8 MB/s (1381–1516) | 1813.4 MB/s (1682–1951) | -21.3% | 2927.3 MB/s (2573–2977) | 2760.6 MB/s (2692–2840) | +6.0% |
| `vless-reality-vision` | 1423.5 MB/s (1359–1695) | - | - | 2885.4 MB/s (2767–2999) | - | - |
| `trojan-tls` | 1455.4 MB/s (1397–1474) | 1627.8 MB/s (1552–1843) | -10.6% | 2896.4 MB/s (2845–3072) | 2716.9 MB/s (2492–2864) | +6.6% |
| `hysteria2` | 605.3 MB/s (580–694) | 585.9 MB/s (555–592) | +3.3% | 671.5 MB/s (653–720) | 642.6 MB/s (631–655) | +4.5% |
| `snell-v6` | 963.7 MB/s (956–1054) | 817.5 MB/s (790–904) | +17.9% | 1874.7 MB/s (1755–1971) | 1546.9 MB/s (1480–1705) | +21.2% |
