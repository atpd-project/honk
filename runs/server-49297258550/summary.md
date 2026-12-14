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
| `ss-aes256` | **2490.1 MB/s (2248–2539)** | 757.8 MB/s (692–779) | +228.6% | **3069.9 MB/s (2594–3156)** | 1385.6 MB/s (1291–1474) | +121.6% | 2.61 / 3.53 ms |
| `ss-chacha20` | **1328.4 MB/s (1266–1374)** | 665.8 MB/s (656–672) | +99.5% | **1637.0 MB/s (1558–1736)** | 1185.2 MB/s (1154–1202) | +38.1% | 2.48 / 3.66 ms |
| `ss-2022` | **2429.1 MB/s (2389–2588)** | 1472.7 MB/s (1263–1662) | +64.9% | **3321.4 MB/s (3163–3366)** | 2028.2 MB/s (1937–2132) | +63.8% | 3.29 / 3.07 ms |
| `ss-2022-multi` | **2494.7 MB/s (2311–2613)** | 1467.6 MB/s (1351–1616) | +70.0% | **3115.6 MB/s (3090–3235)** | 1953.0 MB/s (1647–2118) | +59.5% | 2.60 / 3.52 ms |
| `vless-plain` | **4553.0 MB/s (4507–4913)** | 3173.4 MB/s (3037–3203) | +43.5% | **5750.2 MB/s (5428–6061)** | 3875.5 MB/s (3781–4365) | +48.4% | 2.63 / 3.23 ms |
| `vless-tls-vision` | **1455.3 MB/s (1226–1508)** | 838.6 MB/s (808–925) | +73.5% | **2522.9 MB/s (2417–2781)** | 1362.3 MB/s (1218–1470) | +85.2% | 4.98 / 12.57 ms |
| `vless-reality-vision` | **1305.2 MB/s (1276–1466)** | 799.1 MB/s (693–830) | +63.3% | **2592.5 MB/s (2465–2666)** | 1302.0 MB/s (1261–1390) | +99.1% | 6.11 / 21.76 ms |
| `trojan-tls` | **1518.8 MB/s (1323–1558)** | 937.6 MB/s (867–1065) | +62.0% | **2769.7 MB/s (2729–2851)** | 1471.1 MB/s (1289–1491) | +88.3% | 4.22 / 8.73 ms |
| `hysteria2` | **610.1 MB/s (591–641)** | 525.6 MB/s (516–541) | +16.1% | **628.5 MB/s (608–647)** | 471.9 MB/s (431–501) | +33.2% | 2.56 / 3.72 ms |
| `snell-v6` | **868.6 MB/s (818–917)** | 565.1 MB/s (562–584) | +53.7% | **1750.2 MB/s (1711–1911)** | 1132.4 MB/s (1111–1139) | +54.6% | 3.74 / 3.82 ms |

### 3. Server Swap (`honk` client → `honk` server vs → `shoes` server)

| Protocol | `honk` server 1-Stream | `shoes` server 1-Stream | 1-Stream Δ | `honk` server 4-Stream | `shoes` server 4-Stream | 4-Stream Δ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | 2490.1 MB/s (2248–2539) | 1183.1 MB/s (1096–1329) | +110.5% | 3069.9 MB/s (2594–3156) | 2296.3 MB/s (2221–2457) | +33.7% |
| `ss-chacha20` | 1328.4 MB/s (1266–1374) | 848.7 MB/s (790–919) | +56.5% | 1637.0 MB/s (1558–1736) | 1641.7 MB/s (1600–1687) | -0.3% |
| `ss-2022` | 2429.1 MB/s (2389–2588) | 1603.7 MB/s (1354–1879) | +51.5% | 3321.4 MB/s (3163–3366) | 2726.7 MB/s (2524–2799) | +21.8% |
| `ss-2022-multi` | 2494.7 MB/s (2311–2613) | - | - | 3115.6 MB/s (3090–3235) | - | - |
| `vless-plain` | 4553.0 MB/s (4507–4913) | 2848.2 MB/s (2711–2922) | +59.9% | 5750.2 MB/s (5428–6061) | 4528.7 MB/s (4241–4587) | +27.0% |
| `vless-tls-vision` | 1455.3 MB/s (1226–1508) | 1766.8 MB/s (1684–1919) | -17.6% | 2522.9 MB/s (2417–2781) | 2710.0 MB/s (2675–2762) | -6.9% |
| `vless-reality-vision` | 1305.2 MB/s (1276–1466) | - | - | 2592.5 MB/s (2465–2666) | - | - |
| `trojan-tls` | 1518.8 MB/s (1323–1558) | 1788.7 MB/s (1623–1880) | -15.1% | 2769.7 MB/s (2729–2851) | 2690.6 MB/s (2682–2729) | +2.9% |
| `hysteria2` | 610.1 MB/s (591–641) | 581.0 MB/s (578–596) | +5.0% | 628.5 MB/s (608–647) | 659.0 MB/s (632–666) | -4.6% |
| `snell-v6` | 868.6 MB/s (818–917) | 882.2 MB/s (726–928) | -1.5% | 1750.2 MB/s (1711–1911) | 1516.2 MB/s (1459–1713) | +15.4% |
